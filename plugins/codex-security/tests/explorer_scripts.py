"""Read inline data and renderer code from a standalone explorer document."""

import json
import sys
from html.parser import HTMLParser
from pathlib import Path


class ExplorerScripts(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.data = {}
        self.code = []
        self.chunks = None
        self.feed(html)
        self.close()

    def handle_starttag(self, tag, attrs):
        if tag == "script":
            attrs = dict(attrs)
            assert "src" not in attrs
            self.data_id = attrs["id"] if attrs.get("type") == "application/json" else None
            self.chunks = []

    def handle_data(self, data):
        if self.chunks is not None:
            self.chunks.append(data)

    def handle_endtag(self, tag):
        if tag == "script" and self.chunks is not None:
            text = "".join(self.chunks)
            if self.data_id is None:
                self.code.append(text)
            else:
                assert self.data_id not in self.data
                self.data[self.data_id] = text
            self.chunks = None


if __name__ == "__main__":
    scripts = ExplorerScripts(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps({"data": scripts.data, "code": scripts.code}))
