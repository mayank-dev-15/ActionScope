# v2.0 New Commands

@main.command()
@click.argument("path", default=".", type=click.Path(exists=True))
@click.option("--interval", "-i", default=30, help="Check interval in seconds")
@click.option("--fail-on", default=None, type=click.Choice(["critical", "high", "medium", "low"]))
def watch(path: str, interval: int, fail_on: str | None) -> None:
    """Watch a repository for changes and re-scan automatically."""
    from actionscope.watch import WatchMode, DeltaAnalyzer
    from actionscope.analyzers.risk_engine import build_scan_result
    from actionscope.parsers.workflow import scan_workflows
    from actionscope.parsers.policy_json import scan_policy_files
    from actionscope.parsers.terraform import scan_terraform_files
    from actionscope.reporters.terminal import render_scan_result

    repo_path = os.path.abspath(path)
    console = Console()
    delta = DeltaAnalyzer(os.path.join(repo_path, ".actionscope"))
    console.print("[bold green]Watching " + repo_path + " every " + str(interval) + "s[/bold green]")

    def do_scan(n):
        cs, tp, up, we = scan_workflows(repo_path)
        jf, je = scan_policy_files(repo_path)
        tf, te = scan_terraform_files(repo_path)
        r = build_scan_result(repo_path, cs, tp, jf + tf, up, we + je + te)
        render_scan_result(r, Console())

    WatchMode(repo_path, interval=interval, on_change=do_scan).start()
