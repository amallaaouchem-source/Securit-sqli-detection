#!/usr/bin/env python3
"""Rejoue des scénarios SQLi sur le seul laboratoire local et capture les pages."""

from __future__ import annotations

import time
from pathlib import Path
from urllib.parse import urlsplit

from playwright.sync_api import Browser, Page, Playwright, TimeoutError as PlaywrightTimeoutError
from playwright.sync_api import sync_playwright


ROOT = Path(__file__).resolve().parents[1]
CAPTURE_DIR = ROOT / "captures"
REPORT_PATH = CAPTURE_DIR / "resultats.md"
VULNERABLE_URL = "http://127.0.0.1:8081"
SECURE_URL = "http://127.0.0.1:8082"
NORMAL_LOGIN = {"username": "demo", "password": "password"}
ATTACK_TIME_LIMIT = 4.5


class LocalhostOnly:
    """Bloque toute requête navigateur qui sortirait des deux origines prévues."""

    def __init__(self) -> None:
        self.blocked: list[str] = []

    def allow_only(self, page: Page, expected_url: str) -> None:
        expected = urlsplit(expected_url)
        expected_origin = (expected.scheme, expected.hostname, expected.port)

        def guard(route) -> None:
            target = urlsplit(route.request.url)
            target_origin = (target.scheme, target.hostname, target.port)
            if target_origin != expected_origin:
                self.blocked.append(route.request.url)
                route.abort()
                return
            route.continue_()

        page.route("**/*", guard)


VERSIONS = {
    "vulnerable": {
        "url": VULNERABLE_URL,
        "banner": "Version vulnérable (démo)",
        "label": "vulnérable",
    },
    "secure": {
        "url": SECURE_URL,
        "banner": "Version sécurisée",
        "label": "sécurisée",
    },
}


def new_page(browser: Browser, version: dict, guard: LocalhostOnly) -> Page:
    page = browser.new_page(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
    page.set_default_timeout(15_000)
    guard.allow_only(page, version["url"])
    response = page.goto(version["url"] + "/", wait_until="domcontentloaded", timeout=15_000)
    if response is None or response.status >= 400:
        raise RuntimeError(f"Page indisponible : {version['url']} (HTTP {getattr(response, 'status', 'inconnu')})")
    if page.get_by_text(version["banner"], exact=True).count() != 1:
        raise RuntimeError(f"Bandeau attendu absent sur {version['url']}")
    return page


def submit(page: Page, button_name: str) -> float:
    started = time.perf_counter()
    with page.expect_navigation(wait_until="domcontentloaded", timeout=25_000):
        page.get_by_role("button", name=button_name, exact=True).click()
    return time.perf_counter() - started


def save_capture(page: Page, filename: str) -> None:
    page.screenshot(path=str(CAPTURE_DIR / filename), full_page=True)


def login_case(
    browser: Browser,
    guard: LocalhostOnly,
    version: dict,
    filename: str,
    username: str,
    password: str,
    should_succeed: bool,
) -> dict:
    page: Page | None = None
    try:
        page = new_page(browser, version, guard)
        page.get_by_label("Utilisateur").fill(username)
        page.get_by_label("Mot de passe").fill(password)
        elapsed = submit(page, "Se connecter")
        body = page.locator("body").inner_text()
        succeeded = "Connexion réussie" in body
        expected = succeeded is should_succeed
        detail = "connexion acceptée" if succeeded else "connexion refusée"
        save_capture(page, filename)
        return {"ok": expected, "detail": detail, "elapsed": elapsed}
    except Exception as error:
        return {"ok": False, "detail": f"erreur: {error}", "elapsed": None}
    finally:
        if page is not None:
            page.close()


def search_case(
    browser: Browser,
    guard: LocalhostOnly,
    version: dict,
    filename: str,
    payload: str,
    check,
) -> dict:
    page: Page | None = None
    try:
        page = new_page(browser, version, guard)
        page.get_by_label("Nom du produit").fill(payload)
        elapsed = submit(page, "Rechercher")
        detail, passed = check(page)
        save_capture(page, filename)
        return {"ok": passed, "detail": detail, "elapsed": elapsed}
    except Exception as error:
        return {"ok": False, "detail": f"erreur: {error}", "elapsed": None}
    finally:
        if page is not None:
            page.close()


def count_product_rows(page: Page) -> int:
    return page.locator("tr.product-row").count()


def product_table_text(page: Page) -> str:
    table = page.locator("table.results-table")
    return table.inner_text() if table.count() else ""


def check_auth_secure(page: Page) -> tuple[str, bool]:
    body = page.locator("body").inner_text()
    rejected = "Identifiants invalides." in body and "Connexion réussie" not in body
    return ("tentative rejetée" if rejected else "tentative non rejetée", rejected)


def check_sql_error_vulnerable(page: Page) -> tuple[str, bool]:
    body = page.locator("body").inner_text()
    has_error = "Erreur SQL :" in body and "Requête SQL exécutée" in body
    return ("erreur et requête affichées" if has_error else "erreur attendue absente", has_error)


def check_sql_error_secure(page: Page) -> tuple[str, bool]:
    body = page.locator("body").inner_text()
    safe = "Erreur SQL :" not in body and "SQLSTATE" not in body
    return ("aucun détail SQL révélé" if safe else "détail SQL révélé", safe)


def check_union_vulnerable(page: Page) -> tuple[str, bool]:
    found = "UNION_OK" in product_table_text(page)
    return ("ligne UNION retournée" if found else "ligne UNION absente", found)


def check_union_secure(page: Page) -> tuple[str, bool]:
    found = "UNION_OK" in product_table_text(page)
    return ("aucune ligne UNION" if not found else "ligne UNION retournée", not found)


def check_boolean_true_vulnerable(page: Page) -> tuple[str, bool]:
    count = count_product_rows(page)
    return (f"{count} produit(s) retourné(s)", count > 0)


def check_boolean_false_vulnerable(page: Page) -> tuple[str, bool]:
    count = count_product_rows(page)
    return (f"{count} produit(s) retourné(s)", count == 0)


def check_boolean_secure(page: Page) -> tuple[str, bool]:
    count = count_product_rows(page)
    return (f"{count} produit(s), entrée sans effet SQL", count == 0)


def check_time_vulnerable(page: Page, elapsed: float) -> tuple[str, bool]:
    delayed = elapsed >= ATTACK_TIME_LIMIT
    return (
        f"{elapsed:.2f} s" + (" (délai SQL observé)" if delayed else " (délai non observé)"),
        delayed,
    )


def check_time_secure(page: Page, elapsed: float) -> tuple[str, bool]:
    safe = elapsed < ATTACK_TIME_LIMIT and "Une erreur est survenue." not in page.locator("body").inner_text()
    return (
        f"{elapsed:.2f} s" + (" (sans délai SQL)" if safe else " (délai ou erreur inattendue)"),
        safe,
    )


def check_normal_search(page: Page) -> tuple[str, bool]:
    found = "Clavier" in product_table_text(page)
    return ("Clavier trouvé" if found else "Clavier absent", found)


def timed_search_result(
    browser: Browser,
    guard: LocalhostOnly,
    version: dict,
    filename: str,
    payload: str,
    check,
) -> dict:
    page: Page | None = None
    try:
        page = new_page(browser, version, guard)
        page.get_by_label("Nom du produit").fill(payload)
        elapsed = submit(page, "Rechercher")
        detail, passed = check(page, elapsed)
        save_capture(page, filename)
        return {"ok": passed, "detail": detail, "elapsed": elapsed}
    except Exception as error:
        return {"ok": False, "detail": f"erreur: {error}", "elapsed": None}
    finally:
        if page is not None:
            page.close()


def add_row(
    rows: list[dict],
    label: str,
    payload: str,
    vulnerable_result: dict,
    secure_result: dict,
) -> None:
    rows.append(
        {
            "test": label,
            "payload": payload,
            "vulnerable": vulnerable_result,
            "secure": secure_result,
        }
    )


def elapsed_text(result: dict) -> str:
    elapsed = result["elapsed"]
    return f"{elapsed:.2f} s" if elapsed is not None else "—"


def markdown_cell(value: str) -> str:
    return value.replace("|", "\\|").replace("\n", " ")


def write_report(rows: list[dict], blocked_requests: list[str], error: str | None = None) -> None:
    lines = [
        "# Résultats des captures et tests SQLi",
        "",
        f"- Date : {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Cibles fixes : `{VULNERABLE_URL}` et `{SECURE_URL}` uniquement",
        "- Les captures correspondantes sont enregistrées dans ce dossier.",
        "",
        "| Test | Payload | Résultat vulnérable | Résultat sécurisé | Temps vulnérable / sécurisé |",
        "|---|---|---|---|---|",
    ]
    for row in rows:
        vulnerable = row["vulnerable"]
        secure = row["secure"]
        vulnerable_status = "PASS" if vulnerable["ok"] else "ÉCHEC"
        secure_status = "PASS" if secure["ok"] else "ÉCHEC"
        lines.append(
            f"| {markdown_cell(row['test'])} "
            f"| `{markdown_cell(row['payload'])}` "
            f"| {vulnerable_status} — {markdown_cell(vulnerable['detail'])} "
            f"| {secure_status} — {markdown_cell(secure['detail'])} "
            f"| {elapsed_text(vulnerable)} / {elapsed_text(secure)} |"
        )
    if blocked_requests:
        lines.extend(["", "## Requêtes hors périmètre bloquées", ""])
        lines.extend(f"- `{markdown_cell(url)}`" for url in blocked_requests)
    if error:
        lines.extend(["", f"**Exécution interrompue :** {markdown_cell(error)}"])
    all_passed = all(
        row["vulnerable"]["ok"] and row["secure"]["ok"] for row in rows
    ) and not blocked_requests and error is None
    lines.extend(["", f"**Bilan : {'PASS' if all_passed else 'ÉCHEC'}**", ""])
    REPORT_PATH.write_text("\n".join(lines), encoding="utf-8")


def run_tests(playwright: Playwright) -> int:
    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
    guard = LocalhostOnly()
    rows: list[dict] = []
    browser = playwright.chromium.launch(
        headless=True,
        args=["--no-proxy-server"],
    )
    try:
        vulnerable = VERSIONS["vulnerable"]
        secure = VERSIONS["secure"]
        for version in (vulnerable, secure):
            page = new_page(browser, version, guard)
            page.close()

        auth_payload = "' OR '1'='1' -- "
        add_row(
            rows,
            "01 — Contournement d’authentification",
            auth_payload,
            login_case(
                browser, guard, vulnerable, "01_auth_bypass_vulnerable.png",
                auth_payload, "x", True,
            ),
            login_case(
                browser, guard, secure, "01_auth_bypass_secure.png",
                auth_payload, "x", False,
            ),
        )

        quote_payload = "'"
        add_row(
            rows,
            "02 — Error-based (apostrophe)",
            quote_payload,
            search_case(
                browser, guard, vulnerable, "02_error_based_vulnerable.png",
                quote_payload, check_sql_error_vulnerable,
            ),
            search_case(
                browser, guard, secure, "02_error_based_secure.png",
                quote_payload, check_sql_error_secure,
            ),
        )

        union_payload = "%' UNION SELECT 'UNION_OK', 'preuve', 0 -- "
        add_row(
            rows,
            "03 — UNION-based (3 colonnes)",
            union_payload,
            search_case(
                browser, guard, vulnerable, "03_union_vulnerable.png",
                union_payload, check_union_vulnerable,
            ),
            search_case(
                browser, guard, secure, "03_union_secure.png",
                union_payload, check_union_secure,
            ),
        )

        boolean_payloads = [
            ("vrai", "' AND 1=1 -- "),
            ("faux", "' AND 1=2 -- "),
        ]
        for suffix, payload in boolean_payloads:
            vulnerable_check = (
                check_boolean_true_vulnerable if suffix == "vrai"
                else check_boolean_false_vulnerable
            )
            filename = f"04_boolean_{suffix}"
            add_row(
                rows,
                f"04 — Boolean-based ({suffix})",
                payload,
                search_case(
                    browser, guard, vulnerable, f"{filename}_vulnerable.png",
                    payload, vulnerable_check,
                ),
                search_case(
                    browser, guard, secure, f"{filename}_secure.png",
                    payload, check_boolean_secure,
                ),
            )

        # Le préfixe x rend LIKE '%x' faux pour le jeu de données actuel.
        # Ainsi MySQL évalue SLEEP seulement sur le produit Clavier, une seule fois.
        # Le payload brut "' OR SLEEP(5) -- " s'appellerait après LIKE '%' qui
        # correspond à tous les produits et peut court-circuiter l'appel à SLEEP.
        time_payload = "x' OR (name='Clavier' AND SLEEP(5)) -- "
        add_row(
            rows,
            "05 — Time-based (SLEEP contrôlé)",
            time_payload,
            timed_search_result(
                browser, guard, vulnerable, "05_time_based_vulnerable.png",
                time_payload, check_time_vulnerable,
            ),
            timed_search_result(
                browser, guard, secure, "05_time_based_secure.png",
                time_payload, check_time_secure,
            ),
        )

        add_row(
            rows,
            "06 — Non-régression (connexion)",
            "username=demo ; password=password",
            login_case(
                browser, guard, vulnerable, "06_login_normal_vulnerable.png",
                NORMAL_LOGIN["username"], NORMAL_LOGIN["password"], True,
            ),
            login_case(
                browser, guard, secure, "06_login_normal_secure.png",
                NORMAL_LOGIN["username"], NORMAL_LOGIN["password"], True,
            ),
        )

        search_payload = "Clavier"
        add_row(
            rows,
            "07 — Non-régression (recherche)",
            search_payload,
            search_case(
                browser, guard, vulnerable, "07_search_normal_vulnerable.png",
                search_payload, check_normal_search,
            ),
            search_case(
                browser, guard, secure, "07_search_normal_secure.png",
                search_payload, check_normal_search,
            ),
        )
    finally:
        browser.close()

    write_report(rows, guard.blocked)
    failed = [
        row for row in rows
        if not row["vulnerable"]["ok"] or not row["secure"]["ok"]
    ]
    print(REPORT_PATH.read_text(encoding="utf-8"))
    print(f"\nCaptures : {CAPTURE_DIR}")
    print(f"Rapport : {REPORT_PATH}")
    if failed or guard.blocked:
        print("\nÉCHEC : consulte le tableau ci-dessus et les services locaux.")
        return 1
    print("\nTous les tests ont obtenu le résultat attendu.")
    return 0


def main() -> int:
    CAPTURE_DIR.mkdir(parents=True, exist_ok=True)
    try:
        with sync_playwright() as playwright:
            return run_tests(playwright)
    except PlaywrightTimeoutError as error:
        write_report([], [], f"délai dépassé : {error}")
        print(f"ÉCHEC : délai dépassé. Vérifie que Docker Compose fonctionne : {error}")
        return 2
    except Exception as error:
        write_report([], [], str(error))
        print(f"ÉCHEC : {error}")
        print(f"Rapport de diagnostic : {REPORT_PATH}")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
