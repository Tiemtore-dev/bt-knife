#!/usr/bin/env python3
"""
main.py — Point d'entrée CLI de Donzark (ex bt-knife / Blue Team Knife).
═══════════════════════════════════════════════════════════
CLI défensif pour l'analyse de menaces.

Usage :
  python main.py url https://suspect.site
  python main.py file malware.exe
  python main.py ip 185.143.223.1
  python main.py domain evil.com
  python main.py hash <sha256>
  python main.py pcap capture.pcap --auto-analyze
  python main.py log access.log
  python main.py watch targets.txt --interval 3600
"""

import argparse
import asyncio
import os
import sys

from rich.console import Console

from core.logger import log
from core.utils import VERSION


console = Console()


# ══════════════════════════════════════════════════════════════════════════════
# BANNER
# ══════════════════════════════════════════════════════════════════════════════

BANNER = r"""
[bold bright_white]
    ██████╗  ██████╗ ███╗   ██╗███████╗ █████╗ ██████╗ ██╗  ██╗
    ██╔══██╗██╔═══██╗████╗  ██║╚══███╔╝██╔══██╗██╔══██╗██║ ██╔╝
    ██║  ██║██║   ██║██╔██╗ ██║  ███╔╝ ███████║██████╔╝█████╔╝
    ██║  ██║██║   ██║██║╚██╗██║ ███╔╝  ██╔══██║██╔══██╗██╔═██╗
    ██████╔╝╚██████╔╝██║ ╚████║███████╗██║  ██║██║  ██║██║  ██╗
    ╚═════╝  ╚═════╝ ╚═╝  ╚═══╝╚══════╝╚═╝  ╚═╝╚═╝  ╚═╝╚═╝  ╚═╝
[/bold bright_white][bold red]    ────────────────────────────────────────────────────────────[/bold red]
[dim]    Donzark (ex bt-knife) — Blue Team SOC Platform v{version}[/dim]
"""


# ══════════════════════════════════════════════════════════════════════════════
# Sous-commandes
# ══════════════════════════════════════════════════════════════════════════════

async def cmd_file(args):
    """Analyse un fichier."""
    import os
    from modules.file_analyzer import analyze_file
    from core.reporter import report

    if not os.path.exists(args.target):
        console.print(f"[red]❌ Fichier introuvable : {args.target}[/]")
        return

    result = await analyze_file(
        args.target,
        no_upload=args.no_upload,
        timeout=args.timeout,
    )

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_pcap(args):
    """Analyse un fichier PCAP/CAP/PCAPNG."""
    import os
    from modules.pcap_analyzer import analyze_pcap
    from core.reporter import report

    if not os.path.exists(args.target):
        console.print(f"[red]❌ Fichier PCAP introuvable : {args.target}[/]")
        return

    # En mode offline, désactiver l'auto-analyse TI des IOCs
    auto_analyze = args.auto_analyze and not args.offline

    result = await analyze_pcap(
        args.target,
        auto_analyze=auto_analyze,
        max_iocs=args.max_iocs or 20,
        timeout=args.timeout,
    )
    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_log(args):
    """Analyse un fichier de log."""
    from modules.log_analyzer import analyze_log
    from core.reporter import report

    # En mode offline, forcer l'extraction seule (pas de lookups TI)
    extract_only = args.extract_iocs or args.offline

    result = await analyze_log(
        args.target,
        extract_only=extract_only,
        timeout=args.timeout,
        max_iocs=args.max_iocs or 50,
    )

    # Scan Sigma si disponible (local, pas de réseau)
    try:
        from modules.sigma_engine import SigmaEngine
        sigma = SigmaEngine()
        if sigma.rules:
            sigma_results = sigma.scan_file(args.target)
            result["sigma"] = sigma_results
            if sigma_results.get("total_matches", 0) > 0:
                log.warning(
                    "🚨 Sigma: %d alertes détectées (%d règles)",
                    sigma_results["total_matches"],
                    len(sigma_results.get("alerts", [])),
                )
    except Exception as e:
        log.debug("Sigma non disponible : %s", e)

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_watch(args):
    """Mode surveillance continue."""
    from modules.watch_mode import watch

    await watch(
        targets_file=args.target,
        interval=args.interval or 3600,
        timeout=args.timeout,
    )


async def cmd_netmon(args):
    """Monitoring réseau & historique des connexions."""
    from modules.netmon_analyzer import analyze_netmon
    from core.reporter import report

    mode = args.mode or "full"
    if mode not in ("active", "history", "web", "full"):
        console.print(f"[red]❌ Mode invalide : {mode}. Utilisez active, history, web ou full.[/]")
        return

    result = await analyze_netmon(
        mode=mode,
        analyze=args.analyze and not args.offline,
        max_ips=args.max_ips or 20,
        days=args.days or 7,
        browser=args.browser or "all",
        log_path=args.log_path,
        timeout=args.timeout,
        offline=args.offline,
    )

    report(result, format=args.format, save_path=args.output, quiet=args.quiet)


async def cmd_status(args):
    """Affiche le statut de Donzark."""
    from config import settings
    from sources import get_enabled_sources, get_all_sources
    from rich.table import Table
    from rich.panel import Panel

    all_sources = get_all_sources()
    enabled = [s for s in all_sources if s.enabled]
    disabled = [s for s in all_sources if not s.enabled]

    table = Table(title="📡 Sources de Threat Intelligence", show_header=True, header_style="bold cyan")
    table.add_column("Source", min_width=20)
    table.add_column("Status", min_width=12)
    table.add_column("API Key", min_width=12)

    for s in all_sources:
        status = "[green]✅ Activée[/]" if s.enabled else "[red]❌ Désactivée[/]"
        key_status = "[dim]Non requise[/]"
        if hasattr(s, '_cfg'):
            cfg = s._cfg
            if cfg.requires_key:
                key_status = "[green]Configurée[/]" if cfg.api_key and cfg.api_key != "your_key_here" else "[red]Manquante[/]"
            else:
                key_status = "[dim]Non requise[/]"
        table.add_row(s.name, status, key_status)

    console.print(table)
    console.print(f"\n[bold]{len(enabled)}[/] sources activées / [dim]{len(disabled)} désactivées[/]")

    # ML status
    ml_status = "✅ Activé" if settings.ml.enabled else "❌ Désactivé"
    console.print(f"\n🤖 Moteur ML : {ml_status}")

    # Cache status
    cache_status = "✅ Activé" if settings.cache.enabled else "❌ Désactivé"
    console.print(f"💾 Cache SQLite : {cache_status}")


# ══════════════════════════════════════════════════════════════════════════════
# CLI Parser
# ══════════════════════════════════════════════════════════════════════════════

def build_parser() -> argparse.ArgumentParser:
    """Construit le parser CLI."""
    parser = argparse.ArgumentParser(
        prog="donzark",
        description="Donzark (ex bt-knife) — Plateforme CLI Blue Team SOC & détection hybride",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemples d'utilisation :
  [Analyse de fichiers et réseau]
  donzark file malware.exe --format json     # Analyser un fichier (YARA, SSDeep, PE, OLE)
  donzark pcap capture.pcap --auto-analyze   # Analyser un PCAP et enrichir les IOCs extraits
  donzark log /var/log/nginx/access.log      # Analyser des logs avec Sigma + enrichissement TI

  [Modes d'exécution spéciaux]
  donzark --offline log /var/log/auth.log    # Mode hors-ligne : AUCUNE donnée envoyée sur Internet
  donzark watch targets.txt --interval 3600  # Mode surveillance : vérification toutes les heures
  donzark serve                              # Lancer l'API REST FastAPI + interface Web React
  donzark status                             # Afficher l'état de l'outil et des sources configurées
        """,
    )

    # Options globales
    parser.add_argument("-v", "--verbose", action="store_true", help="Mode verbeux")
    parser.add_argument("-q", "--quiet", action="store_true", help="Mode résumé uniquement")
    parser.add_argument(
        "-f", "--format",
        choices=["terminal", "json", "html"],
        default="terminal",
        help="Format de sortie (défaut: terminal)",
    )
    parser.add_argument("-o", "--output", help="Fichier de sortie")
    parser.add_argument("-t", "--timeout", type=int, default=10, help="Timeout par source en secondes (défaut: 10)")
    parser.add_argument(
        "--offline",
        action="store_true",
        help="Mode hors-ligne : aucun appel API externe (analyse locale uniquement)",
    )

    subparsers = parser.add_subparsers(dest="command", help="Commande")

    # ── File ─────────────────────────────────────────────────────────────
    file_parser = subparsers.add_parser("file", help="Analyse un fichier")
    file_parser.add_argument("target", help="Chemin du fichier")
    file_parser.add_argument("--no-upload", action="store_true", help="Hash lookup uniquement (pas d'upload)")

    # ── PCAP ─────────────────────────────────────────────────────────────
    pcap_parser = subparsers.add_parser("pcap", help="Analyse un fichier PCAP/CAP/PCAPNG")
    pcap_parser.add_argument("target", help="Chemin du fichier PCAP")
    pcap_parser.add_argument("--auto-analyze", action="store_true", default=True,
                             help="Auto-analyse des IOCs extraits (défaut: activé)")
    pcap_parser.add_argument("--no-auto-analyze", dest="auto_analyze", action="store_false",
                             help="Désactive l'auto-analyse des IOCs")
    pcap_parser.add_argument("--max-iocs", type=int, default=20,
                             help="Nombre max d'IOCs à auto-analyser par type (défaut: 20)")

    # ── Log ──────────────────────────────────────────────────────────────
    log_parser = subparsers.add_parser("log", help="Analyse un fichier de log")
    log_parser.add_argument("target", help="Chemin du fichier de log")
    log_parser.add_argument("--extract-iocs", action="store_true", help="Extraction uniquement (pas d'analyse)")
    log_parser.add_argument("--max-iocs", type=int, default=50, help="Nombre max d'IOCs à analyser (défaut: 50)")

    # ── Watch ────────────────────────────────────────────────────────────
    watch_parser = subparsers.add_parser("watch", help="Mode surveillance continue")
    watch_parser.add_argument("target", help="Fichier texte avec les cibles")
    watch_parser.add_argument("--interval", type=int, default=3600, help="Intervalle en secondes (défaut: 3600)")

    # ── Status ───────────────────────────────────────────────────────────
    subparsers.add_parser("status", help="Affiche le statut de Donzark")

    # ── Netmon ──────────────────────────────────────────────────────────
    netmon_parser = subparsers.add_parser(
        "netmon",
        help="Monitoring réseau : connexions actives, historique IP/web, analyse TI",
    )
    netmon_parser.add_argument(
        "mode", nargs="?", default="full",
        choices=["active", "history", "web", "full"],
        help="Mode d'analyse (défaut: full)",
    )
    netmon_parser.add_argument(
        "--analyze", action="store_true",
        help="Analyser les IPs découvertes via les sources TI",
    )
    netmon_parser.add_argument(
        "--max-ips", type=int, default=20,
        help="Nombre max d'IPs à analyser (défaut: 20)",
    )
    netmon_parser.add_argument(
        "--days", type=int, default=7,
        help="Historique sur N jours (défaut: 7)",
    )
    netmon_parser.add_argument(
        "--browser",
        choices=["chrome", "firefox", "safari", "brave", "edge", "all"],
        default="all",
        help="Navigateur cible pour l'historique web (défaut: all)",
    )
    netmon_parser.add_argument(
        "--log-path",
        help="Chemin custom vers un fichier de log système",
    )

    # update-rules parser
    subparsers.add_parser(
        "update-rules",
        help="Mettre à jour automatiquement les règles de détection (Sigma, YARA, Snort)",
    )

    # serve parser (API REST + Web UI)
    serve_parser = subparsers.add_parser(
        "serve",
        help="Lancer l'API REST FastAPI et l'interface Web (port 8000 par défaut)",
    )
    serve_parser.add_argument("--host", default="127.0.0.1", help="Adresse d'écoute (défaut: 127.0.0.1)")
    serve_parser.add_argument("--port", type=int, default=8000, help="Port d'écoute (défaut: 8000)")
    serve_parser.add_argument("--reload", action="store_true", help="Rechargement automatique (dev)")
    serve_parser.add_argument("--no-preload", action="store_true", help="Désactiver le préchauffage des moteurs")

    return parser


async def cmd_update_rules(args):
    """Met à jour les règles de détection (Sigma, YARA, Snort)."""
    from scripts.update_rules import update_all_rules
    update_all_rules()


def cmd_serve(args):
    """Démarre l'API REST FastAPI et l'interface Web Donzark."""
    from api.app import run_server

    run_server(
        host=args.host,
        port=args.port,
        reload=args.reload,
        preload=not args.no_preload,
    )


# ══════════════════════════════════════════════════════════════════════════════
# Main
# ══════════════════════════════════════════════════════════════════════════════

def main():
    """Point d'entrée principal."""
    parser = build_parser()
    args = parser.parse_args()

    if not args.command:
        console.print(BANNER.format(version=VERSION))
        parser.print_help()
        sys.exit(0)

    # Mapping commandes
    commands = {
        "file": cmd_file,
        "pcap": cmd_pcap,
        "log": cmd_log,
        "watch": cmd_watch,
        "status": cmd_status,
        "netmon": cmd_netmon,
        "update-rules": cmd_update_rules,
        "serve": cmd_serve,
    }

    handler = commands.get(args.command)
    if not handler:
        parser.print_help()
        sys.exit(1)

    # Mode offline — activer avant toute commande
    if getattr(args, "offline", False):
        from sources import set_offline_mode
        set_offline_mode(True)

    # Synchronisation auto des règles Sigma (non bloquante / respecte --offline et intervalle)
    if (
        args.command not in ("update-rules", "serve", "status")
        and not getattr(args, "offline", False)
        and os.getenv("DONZARK_AUTO_UPDATE_RULES", "1") != "0"
    ):
        from scripts.update_rules import auto_check_sigma_rules_on_cli
        sync_res = auto_check_sigma_rules_on_cli()
        if sync_res.get("rules_added", 0) > 0:
            log.info(
                "🔄 Sigma mis à jour automatiquement : +%d nouvelle(s) règle(s) (%d doublon(s) ignoré(s))",
                sync_res["rules_added"],
                sync_res.get("duplicates_skipped", 0),
            )

    # Banner
    if not getattr(args, "quiet", False):
        console.print(BANNER.format(version=VERSION))

    try:
        if args.command == "serve":
            handler(args)
        else:
            asyncio.run(handler(args))
    except KeyboardInterrupt:
        console.print("\n[yellow]⏹️ Interrompu par l'utilisateur[/]")
        sys.exit(130)
    except Exception as e:
        log.error("Erreur fatale : %s", e)
        if getattr(args, "verbose", False):
            import traceback
            traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
