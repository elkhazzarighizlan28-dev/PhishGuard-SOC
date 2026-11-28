from src.ui_style import STATIC_CSS, build_hero_html


def test_hero_escapes_html_in_all_fields():
    result = build_hero_html("<script>alert(1)</script>", "<b>x</b>", "a&b")

    assert "<script>" not in result
    assert "&lt;script&gt;" in result
    assert "<b>x</b>" not in result
    assert "a&amp;b" in result


def test_hero_keeps_expected_structure():
    result = build_hero_html("PhishGuard", "Sous-titre", "SOC")

    assert 'class="hero"' in result
    assert "PhishGuard" in result
    assert "Sous-titre" in result


def test_css_is_a_single_style_block():
    css = STATIC_CSS.strip()

    assert css.startswith("<style>")
    assert css.endswith("</style>")