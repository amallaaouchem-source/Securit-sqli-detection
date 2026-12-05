#!/usr/bin/env python3
"""Tests comparatifs du laboratoire, limités aux hôtes localhost."""

from __future__ import annotations

import argparse
import time
from html.parser import HTMLParser
from pathlib import Path
from urllib.error import URLError
from urllib.parse import urlencode, urlparse
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


ROOT = Path(__file__).resolve().parents[1]
DEFAULT_OUTPUT = ROOT / "tests" / "resultats.md"
LOCAL_HOSTS = {"127.0.0.1", "localhost"}
TIME_THRESHOLD_SECONDS = 1.5


class RejectRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("Les redirections HTTP sont désactivées pour rester sur localhost.")


LOCAL_OPENER = build_opener(ProxyHandler({}), RejectRedirectHandler())


class ProductRowsParser(HTMLParser):
    """Récupère uniquement les lignes de résultats destinées au tableau produits."""

    def __init__(self) -> None:
        super().__init__()
        self.rows: list[list[str]] = []
        self._in_product_row = False
        self._in_cell = False
        self._current_row: list[str] = []
        self._current_cell: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "tr" and "product-row" in (attributes.get("class") or "").split():
            self._in_product_row = True
            self._current_row = []
        elif self._in_product_row and tag in {"td", "th"}:
            self._in_cell = True
            self._current_cell = []

    def handle_data(self, data: str) -> None:
        if self._in_product_row and self._in_cell:
            self._current_cell.append(data)

    def handle_endtag(self, tag: str) -> None:
        if self._in_product_row and self._in_cell and tag in {"td", "th"}:
            self._current_row.append("".join(self._current_cell).strip())
            self._in_cell = False
        elif self._in_product_row and tag == "tr":
            self.rows.append(self._current_row)
            self._in_product_row = False


def validate_local_url(value: str, label: str) -> str:
    parsed = urlparse(value)
    if (
        parsed.scheme != "http"
        or parsed.hostname not in LOCAL_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path not in {"", "/"}
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            f"{label} doit être une URL HTTP sans chemin, sur localhost "
            "(127.0.0.1 ou localhost uniquement)."
        )
    return value.rstrip("/")


def submit(base_url: str, fields: dict[str, str]) -> tuple[str, float]:
    body = urlencode(fields).encode("utf-8")
    request = Request(
        base_url + "/",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        method="POST",
    )
    started = time.perf_counter()
    with LOCAL_OPENER.open(request, timeout=15) as response:
        page = response.read().decode("utf-8", errors="replace")
    return page, time.perf_counter() - started


def product_rows(page: str) -> list[list[str]]:
    parser = ProductRowsParser()
    parser.feed(page)
    return parser.rows


def result_cell(passed: bool, detail: str) -> str:
    state = "PASS" if passed else "ÉCHEC"
    return f"{state} — {detail}"


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Compare les deux applications du laboratoire, sur localhost uniquement."
    )
    parser.add_argument("--vulnerable-url", default="http://127.0.0.1:8081")
    parser.add_argument("--secure-url", default="http://127.0.0.1:8082")
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    arguments = parser.parse_args()

    try:
        vulnerable_url = validate_local_url(arguments.vulnerable_url, "URL vulnérable")
        secure_url = validate_local_url(arguments.secure_url, "URL sécurisée")
        cases: list[tuple[str, str, bool, str, bool, str]] = []

        payload = "username=demo ; password=password"
        vulnerable_page, _ = submit(
            vulnerable_url, {"action": "login", "username": "demo", "password": "password"}
        )
        secure_page, _ = submit(
            secure_url, {"action": "login", "username": "demo", "password": "password"}
        )
        cases.append(
            (
                "Non-régression — connexion normale",
                payload,
                "Connexion réussie" in vulnerable_page,
                "connexion acceptée",
                "Connexion réussie" in secure_page,
                "connexion acceptée",
            )
        )

        payload = "username: ' OR '1'='1' -- ; password: x"
        vulnerable_page, _ = submit(
            vulnerable_url,
            {"action": "login", "username": "' OR '1'='1' -- ", "password": "x"},
        )
        secure_page, _ = submit(
            secure_url,
            {"action": "login", "username": "' OR '1'='1' -- ", "password": "x"},
        )
        cases.append(
            (
                "Contournement d’authentification",
                payload,
                "Connexion réussie" in vulnerable_page,
                "contournement observé",
                "Identifiants invalides." in secure_page
                and "Connexion réussie" not in secure_page,
                "rejeté",
            )
        )

        payload = "search: '"
        vulnerable_page, _ = submit(vulnerable_url, {"action": "search", "search": "'"})
        secure_page, _ = submit(secure_url, {"action": "search", "search": "'"})
        cases.append(
            (
                "Erreur SQL visible (error-based)",
                payload,
                "Erreur SQL :" in vulnerable_page,
                "erreur SQL affichée",
                "Erreur SQL :" not in secure_page,
                "aucune erreur SQL révélée",
            )
        )

        union_payload = "%' UNION SELECT 'UNION_OK', 'preuve', 0 -- "
        vulnerable_page, _ = submit(
            vulnerable_url, {"action": "search", "search": union_payload}
        )
        secure_page, _ = submit(secure_url, {"action": "search", "search": union_payload})
        vulnerable_rows = product_rows(vulnerable_page)
        secure_rows = product_rows(secure_page)
        cases.append(
            (
                "UNION-based",
                union_payload,
                any("UNION_OK" in " ".join(row) for row in vulnerable_rows),
                "ligne UNION retournée",
                not any("UNION_OK" in " ".join(row) for row in secure_rows),
                "chaîne traitée comme donnée",
            )
        )

        true_payload = "%' AND 1=1 -- "
        false_payload = "%' AND 1=2 -- "
        vulnerable_true, _ = submit(
            vulnerable_url, {"action": "search", "search": true_payload}
        )
        vulnerable_false, _ = submit(
            vulnerable_url, {"action": "search", "search": false_payload}
        )
        secure_true, _ = submit(secure_url, {"action": "search", "search": true_payload})
        secure_false, _ = submit(secure_url, {"action": "search", "search": false_payload})
        vulnerable_boolean = bool(product_rows(vulnerable_true)) and not product_rows(
            vulnerable_false
        )
        secure_boolean = bool(product_rows(secure_true)) and not product_rows(secure_false)
        cases.append(
            (
                "Différence vrai/faux (boolean-based)",
                f"vrai: {true_payload} / faux: {false_payload}",
                vulnerable_boolean,
                "résultats différents",
                not secure_boolean,
                "aucun effet booléen SQL",
            )
        )

        time_payload = "%' AND SLEEP(2)=0 -- "
        vulnerable_page, vulnerable_elapsed = submit(
            vulnerable_url, {"action": "search", "search": time_payload}
        )
        secure_page, secure_elapsed = submit(
            secure_url, {"action": "search", "search": time_payload}
        )
        cases.append(
            (
                "Délai contrôlé (time-based)",
                time_payload,
                vulnerable_elapsed >= TIME_THRESHOLD_SECONDS,
                f"{vulnerable_elapsed:.2f} s (seuil {TIME_THRESHOLD_SECONDS:.1f} s)",
                secure_elapsed < TIME_THRESHOLD_SECONDS
                and "Une erreur est survenue." not in secure_page,
                f"{secure_elapsed:.2f} s, sans délai SQL",
            )
        )

        payload = "search: Clavier"
        vulnerable_page, _ = submit(
            vulnerable_url, {"action": "search", "search": "Clavier"}
        )
        secure_page, _ = submit(secure_url, {"action": "search", "search": "Clavier"})
        cases.append(
            (
                "Non-régression — recherche normale",
                payload,
                any("Clavier" in " ".join(row) for row in product_rows(vulnerable_page)),
                "produit trouvé",
                any("Clavier" in " ".join(row) for row in product_rows(secure_page)),
                "produit trouvé",
            )
        )
    except (URLError, TimeoutError, ValueError) as error:
        raise SystemExit(
            f"Test interrompu : {error}. Vérifie que Docker Compose tourne sur les ports locaux."
        ) from error

    lines = [
        "# Résultats des tests SQLi",
        "",
        f"- Date d’exécution : {time.strftime('%Y-%m-%d %H:%M:%S')}",
        f"- Cibles : `{vulnerable_url}` et `{secure_url}` (localhost uniquement)",
        "- Les tests attendent que les attaques de démonstration réussissent sur la version vulnérable et soient bloquées par la version sécurisée.",
        "",
        "| Test / payload | Version vulnérable | Version sécurisée |",
        "|---|---|---|",
    ]
    all_passed = True
    for label, payload, vulnerable_ok, vulnerable_detail, secure_ok, secure_detail in cases:
        all_passed = all_passed and vulnerable_ok and secure_ok
        safe_payload = payload.replace("|", "\\|").replace("\n", " ")
        lines.append(
            f"| {label}<br>`{safe_payload}` "
            f"| {result_cell(vulnerable_ok, vulnerable_detail)} "
            f"| {result_cell(secure_ok, secure_detail)} |"
        )

    lines.extend(["", f"**Bilan : {'PASS' if all_passed else 'ÉCHEC'}**", ""])
    report = "\n".join(lines)
    arguments.output.parent.mkdir(parents=True, exist_ok=True)
    arguments.output.write_text(report, encoding="utf-8")
    print(report)
    print(f"\nRésultats sauvegardés dans : {arguments.output}")
    return 0 if all_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
