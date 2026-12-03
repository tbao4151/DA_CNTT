"""Check Markdown destinations against versioned paths, including exact case."""

from html.parser import HTMLParser
from pathlib import Path
import posixpath
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit

from markdown_it import MarkdownIt


LOCAL_PATH = re.compile(r"file://|(?<![a-z0-9])[a-z]:[\\/]", re.IGNORECASE)


class HtmlDestinations(HTMLParser):
    def __init__(self):
        super().__init__()
        self.urls = []

    def handle_starttag(self, tag, attrs):
        self.urls.extend(value for key, value in attrs if key in {"href", "src"} and value)


def destinations(tokens):
    for token in tokens:
        if token.type in {"link_open", "image"}:
            yield token.attrGet("href" if token.type == "link_open" else "src")
        elif token.type in {"html_inline", "html_block"}:
            html = HtmlDestinations()
            html.feed(token.content)
            yield from html.urls
        if token.children:
            yield from destinations(token.children)


def main():
    root = Path(subprocess.check_output(["git", "rev-parse", "--show-toplevel"], text=True).strip())
    names = subprocess.check_output(["git", "ls-files", "-z"], cwd=root).decode().split("\0")
    tracked = {name for name in names if name and (root / name).is_file()}
    directories = {str(parent.as_posix()) for name in tracked for parent in Path(name).parents}
    markdown = MarkdownIt("commonmark").enable("table")
    errors = []
    documents = sorted(name for name in tracked if name.lower().endswith(".md"))
    checked = 0
    for name in documents:
        body = (root / name).read_text(encoding="utf-8-sig")
        for number, line in enumerate(body.splitlines(), 1):
            if LOCAL_PATH.search(line):
                errors.append(f"{name}:{number}: machine-local path")
        for url in destinations(markdown.parse(body)):
            parts = urlsplit(url)
            path = unquote(parts.path)
            if parts.scheme or parts.netloc or not path:
                continue
            checked += 1
            target = posixpath.normpath(posixpath.join(posixpath.dirname(name), path))
            if target not in tracked and target not in directories:
                errors.append(f"{name}: missing versioned target {url}")
    for error in errors:
        print(error, file=sys.stderr)
    print(f"{len(documents)} Markdown files, {checked} relative links, {len(errors)} errors")
    return int(bool(errors))


if __name__ == "__main__":
    sys.exit(main())
