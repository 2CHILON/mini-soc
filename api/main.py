"""MiniSOC API: gives the dashboard alerts and events, after a login."""

import logging
import os
import sys
from typing import Annotated

import uvicorn
from fastapi import APIRouter, Cookie, Depends, FastAPI, HTTPException, Path, Query, Request, Response
from fastapi.responses import JSONResponse
from opensearchpy import OpenSearch
from opensearchpy.exceptions import NotFoundError, OpenSearchException

from auth import ADMIN, SESSION_SECONDS, Auth, TooManyFailures
from models import (
    AlertDetails,
    AlertFilters,
    AlertPage,
    EventFilters,
    EventPage,
    Login,
    Period,
    Stats,
    StatusChange,
    User,
)
from search import Search

log = logging.getLogger("api")

COOKIE = "session"
AlertId = Annotated[str, Path(pattern="^[0-9a-f]{64}$")]


def connect_opensearch():
    return OpenSearch(
        os.environ.get("OPENSEARCH_URL", "https://localhost:9200"),
        http_auth=("admin", os.environ.get("OPENSEARCH_PASSWORD", "")),
        # The demo certificate is the same in every OpenSearch download, so
        # checking it would prove nothing. Use a real one before going online.
        verify_certs=False,
        ssl_show_warn=False,
        timeout=10,
    )


def create_app(search, auth):
    app = FastAPI(title="MiniSOC API")

    async def logged_in(session: Annotated[str | None, Cookie()] = None):
        name = auth.who(session)
        if not name:
            raise HTTPException(401, "Log in first")
        return name

    async def is_admin(name: Annotated[str, Depends(logged_in)]):
        if name != ADMIN:
            raise HTTPException(403, "This account can only view")

    # Everything on the private router needs a login, so a new route cannot forget it.
    public = APIRouter(prefix="/api")
    private = APIRouter(prefix="/api", dependencies=[Depends(logged_in)])

    @app.middleware("http")
    async def protect_answers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        if request.url.path.startswith("/api/"):
            # Keeps private data out of browser and proxy caches.
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.exception_handler(NotFoundError)
    async def not_found(request, error):
        return JSONResponse({"detail": "Not found"}, 404)

    @app.exception_handler(OpenSearchException)
    async def search_failed(request, error):
        # The details can name servers and settings, so they stay in our own log.
        log.error("OpenSearch problem: %s", error)
        return JSONResponse({"detail": "The database is not available"}, 503)

    @public.get("/health")
    async def health():
        """Says that the API runs. Needs no login."""
        return {"status": "ok"}

    @public.post("/login")
    async def log_in(login: Login, request: Request, response: Response) -> User:
        address = request.client.host if request.client else "unknown"
        try:
            token = auth.log_in(login.username, login.password, address)
        except TooManyFailures as error:
            headers = {"Retry-After": str(error.seconds)}
            raise HTTPException(429, "Too many failed logins, try later", headers) from error
        if not token:
            # The name is left out: people sometimes type their password there.
            log.warning("Failed login from %s", address)
            raise HTTPException(401, "Wrong username or password")
        log.info("%s logged in from %s", login.username, address)
        response.set_cookie(
            COOKIE,
            token,
            max_age=SESSION_SECONDS,
            httponly=True,  # Scripts in the page cannot read it.
            samesite="strict",  # Other websites cannot use it.
            secure=request.url.scheme == "https",
        )
        return _user(login.username)

    @private.post("/logout", status_code=204)
    async def log_out(session: Annotated[str, Cookie()], response: Response):
        auth.log_out(session)
        response.delete_cookie(COOKIE)

    @private.get("/me")
    async def me(name: Annotated[str, Depends(logged_in)]) -> User:
        return _user(name)

    # These wait for OpenSearch, so they are not "async": FastAPI then runs each in
    # its own thread, and a slow search does not hold up the others.

    @private.get("/stats")
    def stats(period: Annotated[Period, Query()]) -> Stats:
        return search.stats(period)

    @private.get("/alerts")
    def list_alerts(filters: Annotated[AlertFilters, Query()]) -> AlertPage:
        return search.list_alerts(filters)

    @private.get("/alerts/{alert_id}")
    def get_alert(alert_id: AlertId) -> AlertDetails:
        return search.get_alert(alert_id)

    @private.patch("/alerts/{alert_id}", dependencies=[Depends(is_admin)])
    def change_status(alert_id: AlertId, change: StatusChange) -> AlertDetails:
        search.set_status(alert_id, change.status)
        return search.get_alert(alert_id)

    @private.get("/events")
    def list_events(filters: Annotated[EventFilters, Query()]) -> EventPage:
        return search.list_events(filters)

    app.include_router(public)
    app.include_router(private)
    return app


def _user(name):
    return User(username=name, can_edit=name == ADMIN)


def main():
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s"
    )
    # This library logs every request, which hides our own messages.
    logging.getLogger("opensearch").setLevel(logging.ERROR)
    try:
        auth = Auth(
            os.environ.get("DASHBOARD_ADMIN_PASSWORD", ""),
            os.environ.get("DASHBOARD_VIEWER_PASSWORD", ""),
        )
    except ValueError as error:
        sys.exit(f"{error}. Set it in .env.")
    app = create_app(Search(connect_opensearch()), auth)
    # One process only: sessions are in its memory.
    uvicorn.run(app, host="0.0.0.0", port=8000, log_config=None, server_header=False)


if __name__ == "__main__":
    main()
