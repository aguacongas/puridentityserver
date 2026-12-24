"""Rendu de gabarits Jinja2 pour les pages HTML de l'OP.

Centre unique de la marque blanche (``Branding``) et du rendu des pages
HTML servies par l'application. Toutes les pages HTML partagent le même
gabarit de base (``templates/_base.html``) : encart logo optionnel, pied
de page optionnel. La couleur primaire et le CSS personnalisé vivent dans
la feuille de style dynamique servie sur ``/branding.css`` (générée à
partir de ``Settings`` / ``config.toml``), les styles statiques restent
versionnés dans ``static/css/base.css`` - aucun ``<style>`` inline. Le
texte des gabarits est versionné dans le
package (``templates/``) ; les valeurs de marque ne sont jamais codées en
dur dans la logique métier (``identity/config.py``, ``interfaces/api/*.py``).

``Branding.from_settings`` valide fail-fast : un réglage invalide lève une
erreur claire au démarrage (jamais une 500 à l'exécution). ``RobotsPolicy``
porte la politique robots.txt (texte, pas une page HTML). ``Renderer``
valide au constructeur que les gabarits connus existent et sont compilables.

.. note::
    Autoescape Jinja activé sur toutes les pages. Les fragments HTML
    pré-construits par la logique métier passent par ``safe_fragment``
    (marqués ``markupsafe.Markup``) et ne sont jamais re-échappés —
    jamais de ``| safe`` dans les gabarits, pour laisser ``« autoescape »``
    actif sur tout le reste (règle SonarCloud Web:S5247).
"""

from __future__ import annotations

import gettext
import io
import logging
import re
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from babel.messages.pofile import read_po
from jinja2 import Environment, FileSystemLoader, StrictUndefined, Template
from markupsafe import Markup

from puridentityserver.i18n import (
    DEFAULT_LOCALE,
    SUPPORTED_LOCALES,
    LanguageRegistry,
    current_locale,
    current_next_path,
    supported_locale,
)

_LOGGER = logging.getLogger(__name__)

_TEMPLATES_DIR = Path(__file__).resolve().parent / "templates"
_LOCALE_DIR = Path(__file__).resolve().parent / "locale"

#: Gabarits connus rendus par l'OP — vérifiés au constructeur de ``Renderer``.
KNOWN_TEMPLATES: tuple[str, ...] = (
    "_base.html",
    "landing.html",
    "login.html",
    "signup.html",
    "consent.html",
    "device.html",
    "device_decision.html",
    "logout_success.html",
    "logout_error.html",
    "form_post.html",
    "session_management.html",
    "oid4vp_result.html",
    "auth_error.html",
    "missing_parameters.html",
    "status_page.html",
    "mfa_enroll.html",
    "mfa_verify.html",
    "mfa_codes.html",
    "mfa_unavailable.html",
)

_PRIMARY_COLOR_RE = re.compile(r"(?:#(?:[0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})|[a-zA-Z]{2,20})")

#: Longueurs maximales des valeurs de marque (anti-abus de config).
_MAX_SERVICE_NAME = 100
_MAX_PAGE_TITLE = 200
_MAX_CUSTOM_CSS = 10_000
_MAX_LOGO_SVG = 50_000
_MAX_FOOTER = 500


class _SettingsLike(Protocol):
    branding_service_name: str
    branding_page_title: str
    branding_primary_color: str
    branding_custom_css: str
    branding_logo_svg: str
    branding_footer: str
    robots_user_agent: str
    robots_allow: tuple[str, ...]
    robots_disallow: tuple[str, ...]
    robots_include_sitemap: bool


def _validate_service_name(settings: _SettingsLike) -> str:
    service_name = str(settings.branding_service_name).strip()
    if not service_name:
        raise ValueError("branding_service_name ne doit pas être vide")
    if len(service_name) > _MAX_SERVICE_NAME:
        raise ValueError(f"branding_service_name trop long ({_MAX_SERVICE_NAME} caractères max)")
    return service_name


def _validate_page_title(settings: _SettingsLike) -> str:
    page_title = str(settings.branding_page_title).strip()
    if len(page_title) > _MAX_PAGE_TITLE:
        raise ValueError(f"branding_page_title trop long ({_MAX_PAGE_TITLE} caractères max)")
    return page_title


def _validate_primary_color(settings: _SettingsLike) -> str:
    primary_color = str(settings.branding_primary_color).strip()
    if not _PRIMARY_COLOR_RE.fullmatch(primary_color):
        raise ValueError(
            f"branding_primary_color invalide : {primary_color!r} "
            "(hex #rgb/#rrggbb/#rrggbbaa ou nom CSS court)"
        )
    return primary_color


def _validate_custom_css(settings: _SettingsLike) -> str:
    custom_css = str(settings.branding_custom_css).strip()
    if len(custom_css) > _MAX_CUSTOM_CSS:
        raise ValueError(f"branding_custom_css trop long ({_MAX_CUSTOM_CSS} caractères max)")
    lower_css = custom_css.lower()
    if "</style" in lower_css or "</script" in lower_css:
        raise ValueError("branding_custom_css ne doit pas contenir de balise de fermeture")
    return custom_css


def _validate_logo_svg(settings: _SettingsLike) -> str:
    logo_svg = str(settings.branding_logo_svg).strip()
    if len(logo_svg) > _MAX_LOGO_SVG:
        raise ValueError(f"branding_logo_svg trop long ({_MAX_LOGO_SVG} caractères max)")
    if logo_svg:
        lower_logo = logo_svg.lower()
        if not lower_logo.startswith("<svg"):
            raise ValueError("branding_logo_svg doit commencer par <svg")
        if "<script" in lower_logo:
            raise ValueError("branding_logo_svg ne doit pas contenir de <script>")
    return logo_svg


def _validate_footer(settings: _SettingsLike) -> str:
    footer = str(settings.branding_footer).strip()
    if len(footer) > _MAX_FOOTER:
        raise ValueError(f"branding_footer trop long ({_MAX_FOOTER} caractères max)")
    return footer


@dataclass(frozen=True)
class Branding:
    """Marque blanche des pages HTML (service, titre, couleur, logo, pied de page)."""

    service_name: str = "PurIdentityServer"
    page_title: str = ""
    primary_color: str = "#1d4ed8"
    custom_css: str = ""
    logo_svg: str = ""
    footer: str = ""

    @classmethod
    def from_settings(cls, settings: _SettingsLike) -> Branding:
        """Valide les réglages de marque et en construit un objet ``Branding``.

        Fail-fast : toute valeur invalide lève une ``ValueError`` claire.
        Un logo SVG doit commencer par ``<svg`` et ne pas contenir de
        ``<script`` ; le CSS personnalisé ne doit pas contenir de bloc de
        fermeture (``</style``/``</script``) - la feuille dynamique est
        servie seule (``/branding.css``), il s'agit d'une garde-fou.
        """
        return cls(
            service_name=_validate_service_name(settings),
            page_title=_validate_page_title(settings),
            primary_color=_validate_primary_color(settings),
            custom_css=_validate_custom_css(settings),
            logo_svg=_validate_logo_svg(settings),
            footer=_validate_footer(settings),
        )

    def css(self) -> str:
        """Rend la feuille de style dynamique servie sur ``/branding.css``.

        La couleur primaire est émise en custom property (``--primary-color``)
        que ``static/css/base.css`` consomme via ``var(--primary-color)`` ;
        le CSS personnalisé suit, après un saut de ligne pour préserver les
        bornes de règles.
        """
        lines = [f":root {{ --primary-color: {self.primary_color}; }}"]
        if self.custom_css:
            lines.extend(("", self.custom_css))
        return "\n".join(lines) + "\n"


def _validate_path(value: object, label: str) -> str:
    """Valide un chemin d'accès robots.txt (chemin absolu, sans espaces)."""
    path = str(value).strip()
    if not path:
        raise ValueError(f"{label} : chemin vide")
    if not path.startswith("/"):
        raise ValueError(f"{label} : chemin non absolu {path!r} (doit commencer par /)")
    if " " in path or "\n" in path or "\r" in path:
        raise ValueError(f"{label} : chemin invalide {path!r} (pas d'espace ni de saut de ligne)")
    return path


@dataclass(frozen=True)
class RobotsPolicy:
    """Politique robots.txt servie sur /robots.txt."""

    user_agent: str = "*"
    allow: tuple[str, ...] = ()
    disallow: tuple[str, ...] = ("/",)
    include_sitemap: bool = True

    @classmethod
    def from_settings(cls, settings: _SettingsLike) -> RobotsPolicy:
        """Valide les réglages robots et en construit la politique."""
        user_agent = str(settings.robots_user_agent).strip()
        if not user_agent:
            raise ValueError("robots_user_agent ne doit pas être vide")
        if " " in user_agent or "\n" in user_agent or "\r" in user_agent:
            raise ValueError("robots_user_agent ne doit pas contenir d'espace ni de saut de ligne")
        allow = tuple(_validate_path(p, "robots_allow") for p in settings.robots_allow)
        disallow = tuple(_validate_path(p, "robots_disallow") for p in settings.robots_disallow)
        return cls(
            user_agent=user_agent,
            allow=allow,
            disallow=disallow,
            include_sitemap=bool(settings.robots_include_sitemap),
        )

    def render(self, base_url: str) -> str:
        """Rend le contenu texte de robots.txt."""
        lines = [f"User-agent: {self.user_agent}"]
        lines.extend(f"Disallow: {rule}" for rule in self.disallow)
        lines.extend(f"Allow: {rule}" for rule in self.allow)
        content = "\n".join(lines) + "\n"
        url = base_url.rstrip("/")
        if self.include_sitemap and url:
            content += f"\nSitemap: {url}/sitemap.xml\n"
        return content


def _load_translations(locale: str) -> gettext.GNUTranslations:
    """Charge le catalogue ``.mo`` de ``locale`` (fail-fast).

    Args:
        locale: code de langue supporté (``fr``/``en``/``es``).

    Returns:
        Catalogue gettext de la langue.

    Raises:
        ValueError: si le catalogue n'est pas présent ou illisible.
    """
    try:
        return gettext.translation(
            "puridentityserver",
            localedir=str(_LOCALE_DIR),
            languages=[locale],
            fallback=False,
        )
    except OSError as exc:
        raise ValueError(
            f"Catalogue de traduction introuvable ou illisible pour la langue {locale!r} "
            f"(attendu : {_LOCALE_DIR}/{locale}/LC_MESSAGES/puridentityserver.mo)"
        ) from exc


class _ChainedTranslations:
    """Catalogue administré (issue #382) chaîné sur le catalogue livré de référence.

    Une clé absente — ou à ``msgstr`` vide, exclue à la construction —
    retombe sur la traduction de la langue par défaut livrée (`fr`) :
    jamais la clé brute affichée, jamais de chaîne vide.
    """

    def __init__(self, primary: Mapping[str, str], fallback: gettext.GNUTranslations) -> None:
        """Lie les traductions administrées primaires au catalogue de repli.

        Args:
            primary: ``msgid -> msgstr`` non vides du catalogue administré.
            fallback: catalogue livré de référence (``fr``).
        """
        self._primary = dict(primary)
        self._fallback = fallback

    def gettext(self, msgid: str) -> str:
        """Traduit ``msgid`` : administré d'abord, puis repli livré."""
        if not msgid:
            return msgid
        translated = self._primary.get(msgid)
        return translated if translated else self._fallback.gettext(msgid)

    def ngettext(self, singular: str, plural: str, n: int) -> str:
        """Pluriels : aucun catalogue livré n'en porte — repli intégral."""
        return self._fallback.ngettext(singular, plural, n)

    def info(self) -> dict[str, Any]:
        """Métadonnées du catalogue de repli (compatibilité Jinja/gettext)."""
        return self._fallback.info()


def _make_env(translations: gettext.GNUTranslations | _ChainedTranslations) -> Environment:
    """Construit un environnement Jinja2 avec gettext installé.

    Le gettext est installé via l'extension ``jinja2.ext.i18n`` (mode
    ``newstyle``) : le gabarit appelle ``{{ _("...") }}`` ou ``{% trans %}``
    et la traduction est résolue par le catalogue ``.mo`` de la langue. Le
    mode ``newstyle`` préserve le HTML du msgid (inséré tel quel) et
    échappe les variables passées (``%(name)s`` → valeur
    échappée) ; l'extracteur Babel reconnaît le mîme mode via
    ``newstyle_gettext = true``.

    Args:
        translations: catalogue gettext de la langue cible.

    Returns:
        Environnement Jinja2 compilable (autoescape, StrictUndefined).
    """
    env = Environment(
        loader=FileSystemLoader(_TEMPLATES_DIR),
        autoescape=True,
        undefined=StrictUndefined,
        trim_blocks=True,
        lstrip_blocks=True,
    )
    env.policies["ext.i18n.trimmed"] = True
    env.add_extension("jinja2.ext.i18n")
    # Méthode injectée sur l'environnement par l'extension i18n ajoutée
    # ci-dessus (absente des stubs Jinja2).
    env.install_gettext_translations(translations, newstyle=True)  # type: ignore[attr-defined]
    return env


def _safe_get_template(env: Environment, name: str) -> Template | str:
    """Charge ``name`` ; en cas d'échec, renvoie le message d'erreur."""
    try:
        return env.get_template(name)
    except Exception as exc:
        return f"{name}: {exc}"


def _compile_templates(env: Environment, locale: str) -> dict[str, Template]:
    """Compile tous les gabarits connus dans ``env`` (fail-fast par gabarit).

    Args:
        env: environnement Jinja2 de la langue.
        locale: code de langue (pour le message d'erreur).

    Returns:
        ``{nom: gabarit}`` pour tous les gabarits connus.

    Raises:
        ValueError: si un gabarit est introuvable ou invalide.
    """
    templates: dict[str, Template] = {}
    missing: list[str] = []
    for name in KNOWN_TEMPLATES:
        template = _safe_get_template(env, name)
        if isinstance(template, Template):
            templates[name] = template
        else:
            missing.append(template)
    if missing:
        raise ValueError(
            f"Gabarit(s) de marque introuvable(s) ou invalide(s) "
            f"(langue {locale!r}) : " + "; ".join(missing)
        )
    return templates


def _build_dynamic_translations(
    po_content: bytes,
    *,
    fallback: gettext.GNUTranslations,
    reference_ids: frozenset[str],
) -> _ChainedTranslations:
    """Compile en mémoire un catalogue ``.po`` administré (issue #382).

    Seules les entrées utiles sont retenues : ``msgid`` reconnus (ceux du
    catalogue de référence livré), non ``fuzzy``, à ``msgstr`` non vide,
    hors pluriels. Le reste retombe sur ``fallback`` au rendu.

    Args:
        po_content: octets sources du catalogue téléchargé.
        fallback: catalogue livré de référence (`fr`).
        reference_ids: ``msgid`` reconnus (clés du catalogue de référence).

    Returns:
        Traductions chaînées administré -> livré.

    Raises:
        ValueError: si le catalogue est illisible.
    """
    try:
        catalog = read_po(io.BytesIO(po_content))
    except Exception as exc:
        raise ValueError(f"Catalogue administré illisible : {exc}") from exc
    primary: dict[str, str] = {}
    for message in catalog:
        msgid = message.id
        if not msgid or isinstance(msgid, tuple) or msgid not in reference_ids:
            continue
        if "fuzzy" in message.flags:
            continue
        value = message.string
        if isinstance(value, str) and value:
            primary[msgid] = value
    return _ChainedTranslations(primary, fallback)


def default_renderer() -> Renderer:
    """Rendu par défaut (marque vide) pour les routes construites sans injection."""
    return Renderer()


def safe_fragment(fragment: str) -> Markup:
    """Marque ``fragment`` comme HTML sûr pour Jinja.

    Invariant : ``fragment`` est construit en amont - chaque valeur
    personnelle y passée via ``html.escape(...)`` (``quote=True`` pour les
    attributs) - jamais une valeur libre non échappée. Ces fragments sont
    insérés tels quels dans les gabarits (autoescape Jinja les laisse
    intacts) ; jamais de ``| safe`` dans un gabarit (règle SonarCloud
    Web:S5247).
    """
    return Markup(fragment)  # ruff: ignore[unsafe-markup-use] - invariant documenté : fragment échappé


class Renderer:
    """Rend les gabarits de marque via l'environnement Jinja2 du package.

    Chaque langue livrée possède son propre environnement Jinja2 (avec
    le catalogue gettext correspondant installé), compilé au constructeur :
    un catalogue absent ou un gabarit invalide lève une ``ValueError``
    explicite (jamais une 500 à l'exécution). Les langues administrées
    (issue #382) sont compilées à la demande depuis le registre partagé,
    chaînées sur le catalogue français livré pour les clés absentes.
    """

    def __init__(
        self,
        branding: Branding | None = None,
        *,
        default_locale: str = DEFAULT_LOCALE,
        registry: LanguageRegistry | None = None,
    ) -> None:
        """Compile tous les gabarits connus pour chaque langue livrée (fail-fast).

        Un catalogue de traduction absent, un gabarit absent ou invalide
        lève une ``ValueError`` explicite portant le nom des gabarits
        concernés. Les langues administrées (issue #382) ne sont pas
        compilées ici : elles le sont à la demande, quand le registre
        partagé avec le middleware signale un catalogue nouveau ou une
        version supérieure (cache invalidé à l'écriture, sans redémarrage).

        Args:
            branding: marque à injecter (vide par défaut).
            default_locale: langue de repli quand ``locale`` est absent ou
                non supporté à la requête (``Settings.default_locale``).
            registry: registre des langues administrées (vide = livrées seules).
        """
        self.branding = branding if branding is not None else Branding()
        self.default_locale = supported_locale(default_locale, fallback=DEFAULT_LOCALE)
        self._registry = registry if registry is not None else LanguageRegistry()
        self._templates: dict[str, dict[str, Template]] = {}
        self._translations: dict[str, gettext.GNUTranslations] = {}
        self._dynamic_templates: dict[str, dict[str, Template]] = {}
        self._dynamic_translations: dict[str, _ChainedTranslations] = {}
        self._dynamic_versions: dict[str, int] = {}
        self._dynamic_lock = threading.Lock()
        for locale in SUPPORTED_LOCALES:
            translations = _load_translations(locale)
            self._translations[locale] = translations
            self._templates[locale] = _compile_templates(_make_env(translations), locale)
        reference = self._translations[DEFAULT_LOCALE]
        catalog = getattr(reference, "_catalog", {})
        self._reference_ids = frozenset(key for key in catalog if isinstance(key, str) and key)

    def _resolve_locale(self, locale: str | None) -> str:
        """Langue effective : explicite, sinon contexte de requête, sinon repli."""
        candidate = locale if locale is not None else current_locale()
        return supported_locale(
            candidate,
            fallback=self.default_locale,
            supported=self._registry.supported_codes(),
        )

    def _sync_dynamic(self) -> None:
        """(Re)compile les environnements administrés dont la version a bougé.

        Un catalogue devenu illisible (store altéré hors API) est journalisé
        et ignoré : l'environnement précédent, s'il existe, reste servi ;
        sinon la résolution retombe sur la langue par défaut livrée.
        """
        snapshot = self._registry.snapshot()
        with self._dynamic_lock:
            stale = [code for code in self._dynamic_versions if code not in snapshot]
            for code in stale:
                self._dynamic_versions.pop(code, None)
                self._dynamic_templates.pop(code, None)
                self._dynamic_translations.pop(code, None)
            for code, (version, po_content) in snapshot.items():
                if self._dynamic_versions.get(code) == version:
                    continue
                try:
                    chained = _build_dynamic_translations(
                        po_content,
                        fallback=self._translations[DEFAULT_LOCALE],
                        reference_ids=self._reference_ids,
                    )
                    templates = _compile_templates(_make_env(chained), code)
                except Exception:
                    _LOGGER.warning(
                        "Catalogue administré %r illisible, repli livré", code, exc_info=True
                    )
                    continue
                self._dynamic_versions[code] = version
                self._dynamic_templates[code] = templates
                self._dynamic_translations[code] = chained

    def _effective_locale(
        self, locale: str | None
    ) -> tuple[str, dict[str, Template], gettext.GNUTranslations | _ChainedTranslations]:
        """Langue effective et son environnement compilé (repli livré si besoin)."""
        resolved = self._resolve_locale(locale)
        if resolved in SUPPORTED_LOCALES:
            return resolved, self._templates[resolved], self._translations[resolved]
        self._sync_dynamic()
        templates = self._dynamic_templates.get(resolved)
        if templates is None:
            fallback = self.default_locale
            return fallback, self._templates[fallback], self._translations[fallback]
        return resolved, templates, self._dynamic_translations[resolved]

    def gettext(self, text: str, *, locale: str | None = None) -> str:
        """Traduit ``text`` via le catalogue de la langue effective.

        Usage : chaînes fixes construites côté Python et affichées sur une
        page HTML (libellés de scopes du consentement…). Une chaîne absente
        du catalogue est rendue telle quelle (msgid) — cas des valeurs
        dynamiques (descriptions d'erreur OAuth, motifs de rejet wallet),
        qui ne sont jamais traduites.

        Args:
            text: chaîne source (msgid français, ou valeur dynamique).
            locale: langue cible, ou ``None`` (contexte de requête posé par
                ``LocaleMiddleware``, sinon ``default_locale``).

        Returns:
            Traduction, ou ``text`` inchangé si absent du catalogue (repli
            `fr` livré pour une langue administrée — issue #382).
        """
        _code, _templates, translations = self._effective_locale(locale)
        return translations.gettext(text)

    def render(
        self,
        template_name: str,
        context: Mapping[str, Any] | None = None,
        *,
        locale: str | None = None,
    ) -> str:
        """Rend ``template_name`` avec ``context``.

        ``locale`` sélectionne le catalogue de traduction ; absent ou non
        supporté, la langue du contexte de requête (``LocaleMiddleware``)
        puis la langue de repli (``default_locale``) sont utilisées. Les
        clés ``title_label`` et ``page_title`` sont consommées pour composer
        le ``<title>`` : ``branding.page_title`` (configuration de marque,
        jamais traduite) prime ; sinon ``page_title`` (traduit, usage tel
        quel) ; sinon ``service_name - title_label`` (traduit) ; sinon
        ``service_name``. ``page_title`` et ``title_label`` passés depuis le
        contexte sont traduits via le catalogue ``.mo`` de la langue.
        ``next_path`` (facultatif, défaut ``/``) est le chemin de la page
        courante, injecté au gabarit pour le sélecteur de langue.

        Args:
            template_name: nom du gabarit à rendre.
            context: contexte de rendu (``title_label``/``page_title`` consommés).
            locale: langue de rendu (livrée ou administrée), ou ``None``.

        Returns:
            HTML rendu.
        """
        resolved, locale_templates, translations = self._effective_locale(locale)
        try:
            template = locale_templates[template_name]
        except KeyError as exc:
            raise ValueError(f"Gabarit inconnu : {template_name!r} (langue {resolved!r})") from exc
        ctx = dict(context or {})
        ctx["locale"] = resolved
        ctx["supported_languages"] = [
            (code, code.upper()) for code in self._registry.supported_codes()
        ]
        ctx.setdefault("external_providers", [])
        ctx.setdefault("local_login_enabled", True)
        ctx["next_path"] = str(ctx.get("next_path") or current_next_path() or "/").strip() or "/"
        page_title = str(ctx.pop("page_title", "") or "").strip()
        if page_title:
            page_title = translations.gettext(page_title)
        title_label = str(ctx.pop("title_label", "") or "").strip()
        if title_label:
            title_label = translations.gettext(title_label)
        if self.branding.page_title:
            title = self.branding.page_title
        elif page_title:
            title = page_title
        elif title_label:
            title = f"{self.branding.service_name} - {title_label}"
        else:
            title = self.branding.service_name
        ctx.update(
            {
                "title": title,
                "service_name": self.branding.service_name,
                "logo_svg": safe_fragment(self.branding.logo_svg),
                "footer": self.branding.footer,
            }
        )
        return template.render(**ctx)
