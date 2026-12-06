"""Génère un jeu de test synthétique d'e-mails (phishing / ham).

Sécurité : tous les domaines sont réservés à la documentation
(example.com / .net / .org) et toutes les IP sont en TEST-NET
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24). Les pièces jointes
ne contiennent que des octets inertes.

Usage : python -m scripts.generate_dataset [dossier] [nombre_par_classe]
"""

import random
import sys
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import format_datetime, make_msgid
from pathlib import Path

SEED = 42

BRANDS = ["PayPal", "Microsoft", "Orange", "DHL", "Amazon", "Netflix", "Apple"]
PEOPLE = ["Karim", "Salma", "Youssef", "Nadia", "Omar", "Imane", "Hamza", "Sara"]
DOCS = ["facture", "commande", "releve", "contrat", "bon-de-livraison", "devis"]

MIME = {
    ".pdf": ("application", "pdf"),
    ".docx": (
        "application",
        "vnd.openxmlformats-officedocument.wordprocessingml.document",
    ),
    ".xlsx": (
        "application",
        "vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ),
}


def test_ip(rng):
    block = rng.choice(["192.0.2", "198.51.100", "203.0.113"])
    return f"{block}.{rng.randint(1, 254)}"


def fake_domain(rng, brand):
    word = brand.lower().replace(" ", "")
    typo = word.replace("a", "4", 1) if "a" in word else word + "1"
    return rng.choice(
        [
            f"{typo}-secure.example.com",
            f"{word}-verification.example.net",
            f"{word}-support-center.example.org",
            f"login-{typo}.example.com",
        ]
    )


# --------------------------------------------------------------------------
# Scénarios phishing : chacun renvoie un dict décrivant l'e-mail.
# --------------------------------------------------------------------------

def p_attachment_exe(rng):
    doc = rng.choice(DOCS)
    ext = rng.choice([".pdf.exe", ".doc.exe", ".xls.scr", ".pdf.js", ".docx.bat"])
    return dict(
        from_=f'"Comptabilité" <compta{rng.randint(1, 99)}@example.com>',
        subject=rng.choice(["Facture impayée", "Dernier rappel de paiement", "Document à consulter"]),
        body="Bonjour,\n\nVeuillez trouver ci-joint votre document.\n\nCordialement",
        attachments=[(f"{doc}{ext}", "application", "octet-stream", 15)],
    )


def p_macro(rng):
    ext = rng.choice([".docm", ".xlsm"])
    return dict(
        from_=f"rh{rng.randint(1, 99)}@example.net",
        subject="Document important à valider",
        body="Bonjour,\n\nActivez les macros pour afficher le contenu protégé du document.\n",
        attachments=[(f"{rng.choice(DOCS)}{ext}", "application", "octet-stream", 40)],
    )


def p_credential_ip(rng):
    brand = rng.choice(BRANDS)
    ip = test_ip(rng)
    return dict(
        from_=f'"Support {brand}" <noreply@example.com>',
        subject=f"Vérifiez votre compte {brand}",
        body=(
            f"Connectez-vous pour confirmer votre identité :\n"
            f"http://{ip}/login?id={rng.randint(1000, 9999)}\n"
        ),
        html_link=(f"http://{ip}/login", f"https://www.{brand.lower()}.com/verify"),
    )


def p_typosquat(rng):
    brand = rng.choice(BRANDS)
    domain = fake_domain(rng, brand)
    return dict(
        from_=f'"{brand} Sécurité" <security@{domain}>',
        subject=f"Activité inhabituelle sur votre compte {brand}",
        body=f"Nous avons détecté une connexion suspecte.\nhttp://{domain}/verify\n",
    )


def p_reply_to_urgency(rng):
    brand = rng.choice(BRANDS)
    return dict(
        from_=f'"{brand}" <service@example.com>',
        reply_to=f"collecte{rng.randint(1, 99)}@example.net",
        subject="URGENT : action requise immédiatement",
        body=(
            "Votre compte sera suspendu sous 24 heures.\n"
            "Répondez immédiatement avec vos informations pour éviter la fermeture.\n"
        ),
    )


def p_display_name(rng):
    return dict(
        from_=f'"Direction Générale" <dg{rng.randint(1, 99)}@example.net>',
        reply_to="direction.urgent@example.org",
        subject="Demande confidentielle",
        body="Bonjour,\n\nJe suis en réunion. Répondez-moi vite, c'est urgent et confidentiel.\n",
    )


def p_combo(rng):
    brand = rng.choice(BRANDS)
    ip = test_ip(rng)
    return dict(
        from_=f'"{brand}" <alerte@{fake_domain(rng, brand)}>',
        reply_to="support@example.net",
        subject="URGENT : colis bloqué, paiement requis",
        body=f"Payez les frais immédiatement : http://{ip}/pay\nFacture jointe.\n",
        attachments=[("facture.pdf.exe", "application", "octet-stream", 15)],
    )


def p_hard_social(rng):
    """Ingénierie sociale pure : aucun lien, aucune pièce jointe."""
    name = rng.choice(PEOPLE)
    return dict(
        from_=f'"{name}" <{name.lower()}{rng.randint(1, 99)}@example.com>',
        subject=rng.choice(["Petit service", "Question rapide", "Changement de RIB"]),
        body=(
            "Bonjour,\n\nPouvez-vous effectuer un virement pour moi aujourd'hui ? "
            "Je vous donnerai les détails par retour. Merci de rester discret.\n"
        ),
    )


def p_hard_plain_link(rng):
    """Lien HTTPS vers un domaine sans signal évident."""
    return dict(
        from_=f"info{rng.randint(1, 99)}@example.org",
        subject="Votre document est disponible",
        body=f"Consultez-le ici : https://docs-partage-{rng.randint(10, 99)}.example.org/voir\n",
    )


PHISHING = [
    ("attachment_exe", p_attachment_exe),
    ("macro", p_macro),
    ("credential_ip", p_credential_ip),
    ("typosquat", p_typosquat),
    ("reply_to_urgency", p_reply_to_urgency),
    ("display_name", p_display_name),
    ("combo", p_combo),
    ("hard_social", p_hard_social),
    ("hard_plain_link", p_hard_plain_link),
]


# --------------------------------------------------------------------------
# Scénarios ham
# --------------------------------------------------------------------------

def h_meeting(rng):
    name = rng.choice(PEOPLE)
    return dict(
        from_=f'"{name}" <{name.lower()}@example.com>',
        subject=rng.choice(["Réunion de jeudi", "Point d'équipe", "Compte rendu"]),
        body="Bonjour,\n\nLa réunion est confirmée à 10h en salle B. À jeudi.\n\n" + name,
    )


def h_invoice_pdf(rng):
    return dict(
        from_=f"facturation@example.com",
        subject=f"Votre facture n°{rng.randint(1000, 9999)}",
        body="Bonjour,\n\nVeuillez trouver votre facture en pièce jointe.\n\nCordialement",
        attachments=[(f"facture-{rng.randint(1000, 9999)}.pdf", "application", "pdf", 200)],
    )


def h_newsletter(rng):
    return dict(
        from_='"Le Journal" <newsletter@example.com>',
        subject="Votre newsletter de la semaine",
        body=(
            "Au sommaire :\nhttps://www.example.com/article/1\n"
            "https://www.example.com/article/2\nSe désabonner : https://www.example.com/unsub\n"
        ),
    )


def h_delivery(rng):
    return dict(
        from_='"Suivi colis" <suivi@example.com>',
        subject=f"Votre colis n°{rng.randint(100000, 999999)} est en route",
        body="Suivez votre livraison : https://www.example.com/suivi\nLivraison prévue demain.\n",
    )


def h_colleague_doc(rng):
    ext = rng.choice([".docx", ".xlsx"])
    maintype, subtype = MIME[ext]
    name = rng.choice(PEOPLE)
    return dict(
        from_=f'"{name}" <{name.lower()}@example.com>',
        subject="Document pour relecture",
        body="Salut,\n\nVoici le fichier à relire avant vendredi.\n\n" + name,
        attachments=[(f"{rng.choice(DOCS)}{ext}", maintype, subtype, 300)],
    )


def h_hard_urgent(rng):
    """Légitime mais avec vocabulaire d'urgence et un lien."""
    return dict(
        from_=f'"Service IT" <it@example.com>',
        subject="Important : maintenance urgente ce soir",
        body=(
            "Bonjour,\n\nUne maintenance urgente aura lieu ce soir à 22h. "
            "Merci d'enregistrer votre travail immédiatement.\n"
            "Détails : https://intranet.example.com/maintenance\n"
        ),
    )


def h_hard_mailing_list(rng):
    """Légitime avec un Reply-To différent (liste de diffusion)."""
    return dict(
        from_='"Association" <contact@example.org>',
        reply_to="liste-membres@example.net",
        subject="Assemblée générale du mois prochain",
        body="Bonjour à tous,\n\nL'assemblée générale aura lieu le 15. Répondez à la liste.\n",
    )


HAM = [
    ("meeting", h_meeting),
    ("invoice_pdf", h_invoice_pdf),
    ("newsletter", h_newsletter),
    ("delivery", h_delivery),
    ("colleague_doc", h_colleague_doc),
    ("hard_urgent", h_hard_urgent),
    ("hard_mailing_list", h_hard_mailing_list),
]


# --------------------------------------------------------------------------

def build_message(spec, rng, when):
    msg = EmailMessage()
    msg["From"] = spec["from_"]
    msg["To"] = f"destinataire{rng.randint(1, 500)}@example.org"
    if spec.get("reply_to"):
        msg["Reply-To"] = spec["reply_to"]
    msg["Subject"] = spec["subject"]
    msg["Date"] = format_datetime(when)
    msg["Message-ID"] = make_msgid(domain="example.com")
    msg.set_content(spec["body"])

    link = spec.get("html_link")
    if link:
        href, shown = link
        msg.add_alternative(
            f'<html><body><p>{spec["subject"]}</p><a href="{href}">{shown}</a></body></html>',
            subtype="html",
        )

    for filename, maintype, subtype, size in spec.get("attachments", []):
        msg.add_attachment(
            b"x" * size, maintype=maintype, subtype=subtype, filename=filename
        )
    return msg


def generate(folder, scenarios, prefix, count, rng):
    folder.mkdir(parents=True, exist_ok=True)
    start = datetime(2026, 1, 1, 8, 0, tzinfo=timezone.utc)

    for index in range(count):
        name, factory = scenarios[index % len(scenarios)]
        when = start + timedelta(hours=rng.randint(0, 24 * 300))
        message = build_message(factory(rng), rng, when)
        path = folder / f"{prefix}{index + 1:03d}_{name}.eml"
        path.write_bytes(message.as_bytes())


def main():
    root = Path(sys.argv[1] if len(sys.argv) > 1 else "dataset")
    count = int(sys.argv[2]) if len(sys.argv) > 2 else 50
    rng = random.Random(SEED)

    generate(root / "phishing", PHISHING, "p", count, rng)
    generate(root / "ham", HAM, "h", count, rng)

    print(f"{count} phishing -> {root / 'phishing'}")
    print(f"{count} ham      -> {root / 'ham'}")


if __name__ == "__main__":
    main()
