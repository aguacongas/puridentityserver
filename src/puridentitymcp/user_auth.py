"""Renouvellement proactif du jeton admin en mode utilisateur (issue #436).

En mode ``user``, le MCP obtient un jeton via le grant ``authorization_code``
+ PKCE en demandant à l'utilisateur de se connecter dans son navigateur avec
un compte ayant les droits d'admin — au lieu de recevoir un jeton machine
(``client_credentials``) fourni par l'opérateur. Le jeton (access + refresh)
est persisté sur le disque (``~/.puridentitymcp/tokens.json`` par défaut) et
renouvelé proactivement avant expiration :

- si un ``refresh_token`` est disponible, le grant ``refresh_token`` renouvelle
  le jeton sans navigateur ;
- sinon (ou si le refresh est rejeté), le flow navigateur reprend : URL
  d'autorisation, écoute du callback de redirection sur le loopback, échange
  du code contre un jeton.

Aucun secret n'est journalisé : les logs portent les étapes et la date
d'expiration formatée, jamais les jetons, les codes ni les codes PKCE.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import logging
import secrets
import time
import webbrowser
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx

from puridentitymcp.refresh import decode_token_expiry, format_expiry

_logger = logging.getLogger("puridentitymcp")

_DEFAULT_SKEW_SECONDS = 60.0
_DEFAULT_TIMEOUT = 30.0
_DEFAULT_MAX_ATTEMPTS = 6
_DEFAULT_RETRY_DELAY_SECONDS = 10.0
_DEFAULT_CALLBACK_TIMEOUT_SECONDS = 600.0


class UserAuthError(RuntimeError):
    """Echec de l'obtention ou du renouvellement du jeton utilisateur."""


def _default_open_url(url: str) -> None:
    """Ouvre le navigateur par défaut (remplaçable par les tests)."""
    webbrowser.open(url)


def _callback_response_html() -> bytes:
    """Construit la page HTML renvoyée au navigateur après le callback réussi."""
    return (
        "HTTP/1.1 200 OK\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Connection: close\r\n"
        "\r\n"
        "<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
        "<title>Connexion réussie</title></head><body>"
        "<h1>Connexion réussie</h1>"
        "<p>Vous pouvez fermer cette fenêtre et revenir à votre agent.</p>"
        "</body></html>"
    ).encode()


def _callback_error_html() -> bytes:
    """Construit la page HTML renvoyée au navigateur si le callback échoue."""
    return (
        "HTTP/1.1 400 Bad Request\r\n"
        "Content-Type: text/html; charset=utf-8\r\n"
        "Connection: close\r\n"
        "\r\n"
        "<!doctype html><html lang='fr'><head><meta charset='utf-8'>"
        "<title>Connexion impossible</title></head><body>"
        "<h1>Connexion impossible</h1>"
        "<p>La redirection a échoué. Revenez à votre agent.</p>"
        "</body></html>"
    ).encode()


async def _reject_callback(
    writer: asyncio.StreamWriter,
    future: asyncio.Future[str],
    message: str,
) -> None:
    """Rejette le callback : réponse d'erreur au navigateur puis exception future."""
    with contextlib.suppress(Exception):
        writer.write(_callback_error_html())
        await writer.drain()
    with contextlib.suppress(Exception):
        writer.close()
        await writer.wait_closed()
    if not future.done():
        future.set_exception(UserAuthError(message))


async def _handle_callback(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    path: str,
    expected_state: str,
    future: asyncio.Future[str],
) -> None:
    """Traite une requête de callback : valide le state et extrait le code.

    Args:
        reader: Flux de lecture de la requête HTTP.
        writer: Flux d'écriture de la réponse.
        path: Chemin attendu de la redirection.
        expected_state: State attendu (anti-CSRF).
        future: Future résolu avec le code d'autorisation (ou exception).
    """
    try:
        raw = await reader.read(16384)
        text = raw.decode("utf-8", errors="replace")
        request_line = text.split("\r\n", 1)[0]
        parts = request_line.split(" ")
        target = parts[1] if len(parts) >= 2 else ""
        target_path = urlparse(target).path
        if target_path != path:
            await _reject_callback(
                writer, future, f"chemin de redirection inattendu : {target_path}"
            )
            return
        params = dict(parse_qsl(urlparse(target).query))
        error = params.get("error")
        state = params.get("state")
        code = params.get("code")
        if error or not code:
            await _reject_callback(
                writer,
                future,
                f"le callback de redirection a échoué : {error or 'code absent'}",
            )
            return
        if state != expected_state:
            await _reject_callback(writer, future, "state de redirection invalide (anti-CSRF)")
            return
        writer.write(_callback_response_html())
        await writer.drain()
        writer.close()
        await writer.wait_closed()
        if not future.done():
            future.set_result(code)
    except Exception as error:
        if not future.done():
            future.set_exception(UserAuthError(f"le callback de redirection a échoué : {error}"))


@dataclass
class _StoredTokens:
    """Jeton persisté sur le disque (access + refresh + expiration)."""

    access_token: str
    refresh_token: str | None
    expires_at: float | None


class UserTokenManager:
    """Obtient et renouvelle un jeton admin via le navigateur (mode utilisateur).

    Args:
        base_url: URL de base de l'OP (ex. ``http://127.0.0.1:8000``).
        client_id: Client public enregistré (``authorization_code`` + PKCE +
            ``offline_access``).
        redirect_uri: URI de redirection loopback du client (ex.
            ``http://127.0.0.1:8766/callback``).
        token_file: Fichier de persistance JSON du jeton (access + refresh).
        scopes: Scopes demandés à la connexion. ``offline_access`` déclenche
            l'émission du refresh token.
        skew_seconds: Marge avant expiration à laquelle le jeton est renouvelé.
        timeout: Timeout d'une requête HTTP.
        max_attempts: Tentatives HTTP par appel (5xx/réseau) avant abandon.
        retry_delay_seconds: Délai entre deux tentatives.
        callback_timeout: Timeout d'attente du callback de redirection (s).
        transport: Transport HTTP injectable (tests).
        open_url: Injection d'ouverture de navigateur (tests).
        wait_for_callback: Injection d'écoute du callback (tests).

    Attributes:
        Les appels `current_token` / `force_refresh` sont paresseux et protégés
        par un verrou asynchrone.
    """

    def __init__(
        self,
        base_url: str,
        client_id: str,
        redirect_uri: str,
        token_file: str,
        *,
        scopes: tuple[str, ...] = ("openid", "admin", "offline_access"),
        skew_seconds: float = _DEFAULT_SKEW_SECONDS,
        timeout: float = _DEFAULT_TIMEOUT,
        max_attempts: int = _DEFAULT_MAX_ATTEMPTS,
        retry_delay_seconds: float = _DEFAULT_RETRY_DELAY_SECONDS,
        callback_timeout: float = _DEFAULT_CALLBACK_TIMEOUT_SECONDS,
        transport: httpx.AsyncBaseTransport | None = None,
        open_url: Callable[[str], None] | None = None,
        wait_for_callback: Callable[[str, str], Awaitable[str]] | None = None,
    ) -> None:
        """Conserve les paramètres du flow (sans effet tant que le jeton n'est pas requis)."""
        self._base_url = base_url.rstrip("/")
        self._client_id = client_id
        self._redirect_uri = redirect_uri
        self._token_file = Path(token_file).expanduser()
        self._scopes = scopes
        self._skew_seconds = skew_seconds
        self._timeout = timeout
        self._max_attempts = max_attempts
        self._retry_delay_seconds = retry_delay_seconds
        self._callback_timeout = callback_timeout
        self._transport = transport
        self._open_url = open_url or _default_open_url
        self._wait_for_callback = wait_for_callback or self._listen_for_callback
        self._lock = asyncio.Lock()
        self._client: httpx.AsyncClient | None = None

    # -- cycle de vie ----------------------------------------------------------

    async def current_token(self) -> str:
        """Retourne le jeton courant, en le renouvelant au besoin.

        Returns:
            Le jeton d'accès admin frais.

        Raises:
            UserAuthError: Si l'obtention échoue définitivement.
        """
        async with self._lock:
            stored = self._load()
            if (
                stored is not None
                and stored.expires_at is not None
                and stored.expires_at - time.time() > self._skew_seconds
            ):
                return stored.access_token
            return await self._ensure_token(stored)

    async def force_refresh(self) -> str:
        """Renouvelle le jeton immédiatement (ignoré le seuil).

        Returns:
            Le jeton d'accès admin frais.

        Raises:
            UserAuthError: Si l'obtention échoue définitivement.
        """
        async with self._lock:
            stored = self._load()
            return await self._ensure_token(stored)

    async def aclose(self) -> None:
        """Ferme le client HTTP partagé."""
        if self._client is not None:
            await self._client.aclose()
            self._client = None

    # -- renouvellement ----------------------------------------------------------

    async def _ensure_token(self, stored: _StoredTokens | None) -> str:
        """Renouvelle via le refresh token, ou retombe sur le flow navigateur."""
        refresh_token = stored.refresh_token if stored else None
        if refresh_token:
            fresh = await self._refresh_with_token(refresh_token)
            if fresh:
                return fresh
            self._clear_stored()
        return await self._browser_flow()

    async def _refresh_with_token(self, refresh_token: str) -> str | None:
        """Renouvelle via le grant refresh_token.

        Args:
            refresh_token: Refresh token persisté.

        Returns:
            Le jeton d'accès frais, ou None si le refresh a été rejeté (4xx).

        Raises:
            UserAuthError: Si toutes les tentatives 5xx/réseau échouent.
        """
        endpoint = f"{self._base_url}/token"
        payload = {
            "grant_type": "refresh_token",
            "client_id": self._client_id,
            "refresh_token": refresh_token,
        }
        result = await self._post_token_form(endpoint, payload, auth_rejected_fallback=True)
        if result is None:
            return None
        access_token, expires_at, new_refresh = result
        self._save_tokens(access_token, expires_at, new_refresh or refresh_token)
        return access_token

    async def _browser_flow(self) -> str:
        """Ouvre le flow navigateur complet (consentement, échange du code).

        Returns:
            Le jeton d'accès frais.

        Raises:
            UserAuthError: Si le flow est interrompu ou l'échange rejeté.
        """
        verifier = secrets.token_urlsafe(32)
        challenge = (
            base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest())
            .decode()
            .rstrip("=")
        )
        state = secrets.token_urlsafe(16)
        params = {
            "response_type": "code",
            "client_id": self._client_id,
            "redirect_uri": self._redirect_uri,
            "scope": " ".join(self._scopes),
            "state": state,
            "code_challenge": challenge,
            "code_challenge_method": "S256",
        }
        url = f"{self._base_url}/authorize?{urlencode(params)}"
        # La URL porte le state et le code_challenge : seul le point d'entrée est
        # journalisé, jamais la query.
        _logger.info("connexion admin requise — ouverture du navigateur")
        await asyncio.to_thread(self._open_url, url)
        try:
            code = await self._wait_for_callback(self._redirect_uri, state)
        except TimeoutError as exc:
            raise UserAuthError(
                f"aucune réponse du callback dans le délai de {self._callback_timeout:.0f} s — "
                "le navigateur n'a pas été utilisé ou la redirection a échoué"
            ) from exc
        endpoint = f"{self._base_url}/token"
        payload = {
            "grant_type": "authorization_code",
            "client_id": self._client_id,
            "code": code,
            "redirect_uri": self._redirect_uri,
            "code_verifier": verifier,
        }
        result = await self._post_token_form(endpoint, payload, auth_rejected_fallback=False)
        if result is None:
            raise UserAuthError("l'échange du code d'autorisation a été rejeté")
        access_token, expires_at, new_refresh = result
        self._save_tokens(access_token, expires_at, new_refresh or "")
        return access_token

    # -- HTTP --------------------------------------------------------------------

    async def _post_token_form(
        self,
        endpoint: str,
        payload: dict[str, str],
        *,
        auth_rejected_fallback: bool,
    ) -> tuple[str, float | None, str | None] | None:
        """Envoie un formulaire au token endpoint avec retries (5xx/réseau).

        Args:
            endpoint: URL du token endpoint.
            payload: Champs du formulaire.
            auth_rejected_fallback: True si un 4xx doit retomber sur ``None``
                (le flow navigateur reprend ensuite), False si un 4xx doit
                lever ``UserAuthError``.

        Returns:
            Le jeton d'accès frais (avec son expiration et le refresh token),
            ou ``None`` si un 4xx est reçu en fallback.

        Raises:
            UserAuthError: Si toutes les tentatives 5xx/réseau échouent, ou si
                un 4xx est reçu sans fallback.
        """
        last_error = "erreur inconnue"
        for attempt in range(1, self._max_attempts + 1):
            try:
                response = await self._post_form(endpoint, payload)
            except (TimeoutError, httpx.HTTPError) as error:
                last_error = str(error)
                if attempt < self._max_attempts:
                    await asyncio.sleep(self._retry_delay_seconds)
                    continue
                raise UserAuthError(
                    f"le token endpoint a échoué après {attempt} tentatives : {last_error}"
                ) from error
            if 200 <= response.status_code < 300:
                return self._parse_token_response(response)
            if 400 <= response.status_code < 500:
                if auth_rejected_fallback:
                    _logger.warning("le grant a été rejeté (HTTP %s)", response.status_code)
                    return None
                raise UserAuthError(
                    f"le token endpoint a rejeté la demande (HTTP {response.status_code} : "
                    f"{response.text[:200]})"
                )
            last_error = f"HTTP {response.status_code} : {response.text[:200]}"
            if attempt < self._max_attempts:
                await asyncio.sleep(self._retry_delay_seconds)
                continue
            raise UserAuthError(
                f"le token endpoint a échoué après {attempt} tentatives : {last_error}"
            )
        return None  # unreachable : la boucle retourne ou lève toujours

    async def _post_form(self, endpoint: str, payload: dict[str, str]) -> httpx.Response:
        """Envoie un formulaire au token endpoint (client partagé, timeout)."""
        client = self._get_client()
        return await client.post(endpoint, data=payload)

    def _get_client(self) -> httpx.AsyncClient:
        """Retourne (ou crée) le client HTTP partagé."""
        if self._client is None:
            self._client = httpx.AsyncClient(
                timeout=self._timeout,
                transport=self._transport,
                follow_redirects=True,
            )
        return self._client

    def _parse_token_response(
        self, response: httpx.Response
    ) -> tuple[str, float | None, str | None]:
        """Parse une réponse de token endpoint.

        Args:
            response: Réponse HTTP (2xx).

        Returns:
            Tuple ``(access_token, expires_at, refresh_token)``.

        Raises:
            UserAuthError: Si la réponse ne porte pas d'access_token.
        """
        try:
            payload = response.json()
        except ValueError as error:
            raise UserAuthError("la réponse du token endpoint n'est pas du JSON") from error
        if not isinstance(payload, dict):
            raise UserAuthError("la réponse du token endpoint n'est pas un objet JSON")
        access_token = str(payload.get("access_token", ""))
        if not access_token:
            raise UserAuthError("la réponse du token endpoint ne porte pas d'access_token")
        expires_in = payload.get("expires_in")
        expires_at: float | None = None
        if isinstance(expires_in, (int, float)) and expires_in > 0:
            expires_at = time.time() + float(expires_in)
        else:
            exp = decode_token_expiry(access_token)
            if exp is not None:
                expires_at = exp
        refresh_token = str(payload.get("refresh_token", "")) or None
        _logger.info("jeton utilisateur renouvelé (exp : %s)", format_expiry(expires_at))
        return access_token, expires_at, refresh_token

    # -- persistance -------------------------------------------------------------

    def _load(self) -> _StoredTokens | None:
        """Charge le jeton persisté (si valide pour cet OP et ce client).

        Returns:
            Le jeton persisté, ou None si aucun jeton valide n'est persisté.
        """
        try:
            raw = self._token_file.read_text(encoding="utf-8")
            payload = json.loads(raw)
        except (OSError, ValueError):
            return None
        if not isinstance(payload, dict):
            return None
        if payload.get("base_url") != self._base_url:
            return None
        if payload.get("client_id") != self._client_id:
            return None
        access_token = str(payload.get("access_token", ""))
        if not access_token:
            return None
        expires_raw = payload.get("expires_at")
        expires_at = float(expires_raw) if isinstance(expires_raw, (int, float)) else None
        refresh_token = str(payload.get("refresh_token", "")) or None
        return _StoredTokens(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
        )

    def _save_tokens(self, access_token: str, expires_at: float | None, refresh_token: str) -> None:
        """Persiste le jeton (access + refresh) sur le disque, mode 600."""
        self._token_file.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "base_url": self._base_url,
            "client_id": self._client_id,
            "access_token": access_token,
            "refresh_token": refresh_token,
            "expires_at": expires_at,
        }
        self._token_file.write_text(json.dumps(payload), encoding="utf-8")
        with contextlib.suppress(OSError):
            self._token_file.chmod(0o600)  # Windows ne garantit pas chmod

    def _clear_stored(self) -> None:
        """Supprime le jeton persisté (refresh rejeté)."""
        with contextlib.suppress(OSError):
            self._token_file.unlink(missing_ok=True)

    # -- callback de redirection --------------------------------------------------

    async def _listen_for_callback(self, redirect_uri: str, expected_state: str) -> str:
        """Écoute le callback de redirection sur le loopback.

        Args:
            redirect_uri: URI de redirection (``http://127.0.0.1:PORT/path``).
            expected_state: State attendu (anti-CSRF).

        Returns:
            Le code d'autorisation.

        Raises:
            UserAuthError: Si l'écoute échoue, le state ne correspond pas, ou
                le callback arrive avec une erreur.
        """
        parsed = urlparse(redirect_uri)
        host = parsed.hostname or "127.0.0.1"
        port = parsed.port
        path = parsed.path or "/callback"
        if port is None:
            raise UserAuthError(f"le redirect_uri n'a pas de port explicite : {redirect_uri}")
        if host not in ("127.0.0.1", "localhost", "::1"):
            raise UserAuthError(
                "le redirect_uri doit pointer sur le loopback "
                f"(127.0.0.1, localhost ou ::1) : {host}"
            )

        loop = asyncio.get_running_loop()
        future: asyncio.Future[str] = loop.create_future()

        try:
            server = await asyncio.start_server(
                lambda r, w: _handle_callback(r, w, path, expected_state, future),
                host,
                port,
            )
        except OSError as error:
            raise UserAuthError(
                f"impossible d'écouter le callback sur {host}:{port} : {error}"
            ) from error

        try:
            async with server:
                return await asyncio.wait_for(future, timeout=self._callback_timeout)
        except TimeoutError as error:
            raise UserAuthError(
                f"délai d'attente du callback dépassé ({self._callback_timeout} s)"
            ) from error
