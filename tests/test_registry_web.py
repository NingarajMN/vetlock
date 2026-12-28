from __future__ import annotations

import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
WEB_DIR = REPO_ROOT / "apps" / "registry-web"

REQUIRED_FILES = (
    "index.html",
    "styles.css",
    "app.js",
    "README.md",
)

FORBIDDEN_JS_TOKENS = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval",
)


def test_registry_web_files_exist() -> None:
    for filename in REQUIRED_FILES:
        path = WEB_DIR / filename
        assert path.is_file(), f"Missing required registry web file: {path}"
        assert path.stat().st_size > 0, f"Registry web file is empty: {path}"


def test_index_html_structure_and_security() -> None:
    html = (WEB_DIR / "index.html").read_text(encoding="utf-8")

    assert "<title>VetLock Public Trust Registry</title>" in html
    assert 'href="styles.css"' in html
    assert 'src="app.js"' in html

    # Must not contain inline event handlers (onclick=, onload=, oninput=, etc.)
    inline_handlers = re.findall(r"\bon[a-z]+\s*=", html, flags=re.IGNORECASE)
    assert inline_handlers == [], f"Found forbidden inline event handlers: {inline_handlers}"

    # Must not contain inline <script> bodies
    inline_scripts = re.findall(
        r"<script(?![^>]*\bsrc=)[^>]*>.*?</script>",
        html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    assert inline_scripts == [], "Found forbidden inline <script> block in index.html"

    # Expected kind filter values
    for kind in ("all", "remote_mcp", "npm_mcp", "pypi_mcp", "skill_repo"):
        assert f'value="{kind}"' in html, f"Missing kind filter option: {kind}"

    # Expected grade filter pills
    for grade in ("ALL", "A", "B", "C", "D", "F", "U"):
        assert f'data-grade="{grade}"' in html, f"Missing grade filter pill: {grade}"

    # Unrated KPI card kept distinct from Grade A-B
    assert 'id="kpi-unrated"' in html
    assert "Unrated (U)" in html


def test_app_js_xss_safety_and_guards() -> None:
    js = (WEB_DIR / "app.js").read_text(encoding="utf-8")

    for token in FORBIDDEN_JS_TOKENS:
        assert token not in js, f"Forbidden XSS sink or unsafe token found in app.js: {token}"

    assert "document.createElement" in js
    assert ".textContent" in js

    # detail_path regex guard matching ^targets/[a-f0-9]{16}\.json$
    assert re.search(r"\^targets\\/\[a-f0-9\]\{16\}\\\.json\$", js), (
        "app.js must guard detail_path with /^targets\\/[a-f0-9]{16}\\.json$/"
    )

    # ?data= query param traversal / scheme guards
    assert 'includes("..")' in js
    assert 'includes("//")' in js
    assert 'includes(":")' in js

    # Helpful CLI export instruction in empty/error state
    assert "vetlock observatory export --out-dir apps/registry-web" in js

    # Honest UNRATED Grade U and telemetry display
    assert '"U"' in js
    assert '"Unrated"' in js
    assert "Unrated — no successful poll recorded yet." in js
    for label in ("Confidence", "Freshness", "Poll Success", "Snapshots"):
        assert f'"{label}"' in js

    css = (WEB_DIR / "styles.css").read_text(encoding="utf-8")
    assert ".grade-U" in css


def test_readme_documents_export_and_local_server() -> None:
    readme = (WEB_DIR / "README.md").read_text(encoding="utf-8")
    assert "vetlock observatory export --out-dir apps/registry-web" in readme
    assert "python -m http.server" in readme
