from email.message import EmailMessage

from src.detection_engine import analyze_email
from src.email_parser import parse_email_bytes


def _eml(filename, maintype="application", subtype="octet-stream"):
    msg = EmailMessage()
    msg["From"] = "support@example.com"
    msg["To"] = "victime@example.org"
    msg["Subject"] = "Document"
    msg.set_content("Bonjour")
    msg.add_attachment(
        b"x" * 15,
        maintype=maintype,
        subtype=subtype,
        filename=filename,
    )
    return msg.as_bytes()


def _types(result):
    return {finding["type"] for finding in result["findings"]}


def test_double_extension_executable_is_scored():
    result = analyze_email(parse_email_bytes(_eml("facture.pdf.exe")))

    assert "DANGEROUS_ATTACHMENT" in _types(result)
    assert "DOUBLE_EXTENSION_ATTACHMENT" in _types(result)
    assert result["risk_score"] >= 70
    assert result["risk_level"] != "LOW"
    assert result["total_findings"] == len(result["findings"])


def test_macro_document_is_scored():
    result = analyze_email(parse_email_bytes(_eml("rapport.docm")))

    assert "MACRO_ENABLED_ATTACHMENT" in _types(result)


def test_plain_pdf_adds_no_attachment_finding():
    result = analyze_email(
        parse_email_bytes(_eml("facture.pdf", "application", "pdf"))
    )

    assert _types(result).isdisjoint(
        {
            "DANGEROUS_ATTACHMENT",
            "DOUBLE_EXTENSION_ATTACHMENT",
            "MACRO_ENABLED_ATTACHMENT",
            "ATTACHMENT_MIME_MISMATCH",
        }
    )
