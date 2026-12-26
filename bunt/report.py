from rich import box
from rich.console import Console
from rich.markup import escape
from rich.table import Table

STYLES = {"OK": "green", "WEAK": "yellow", "MISSING": "red"}


def render(result):
    console = Console()
    with console.capture() as capture:
        console.print(f"Target: {escape(result['target'])}")
        console.print(f"TLS:    {escape(result['tls'])}")

        table = Table(title="Security headers (first page)", box=box.ASCII, show_lines=True)
        for column in ("Header", "Status", "Why / Fix"):
            table.add_column(column, overflow="fold")
        for f in result["pages"][0]["findings"]:
            notes = [] if f["status"] == "OK" else [f["detail"], f["fix"] and f"fix: {f['fix']}"]
            table.add_row(f["name"], f"[{STYLES[f['status']]}]{f['status']}[/]",
                          escape("\n".join(n for n in notes if n)))
        console.print(table)

        issues = sorted(set(result["tls_issues"]).union(*(p["issues"] for p in result["pages"])))
        if issues:
            console.print("[bold]Other issues:[/]")
            for issue in issues:
                console.print(f"  [yellow]![/] {escape(issue)}")

        console.print(f"\nPages scanned: {len(result['pages'])}")
        for page in result["pages"]:
            console.print(f"  {page['score']:>3}/100  {escape(page['url'])}")
        console.print(f"\n[bold]Average header score: {result['score']}/100[/]")
    return capture.get()