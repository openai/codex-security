# Offline rendering

The release embeds browser code and licenses from pinned npm packages.
Opening a board requires no CDN or web fonts.

- Marked parses Markdown.
- DOMPurify sanitizes the result.
- KaTeX renders equations as MathML.
- @noble/hashes hashes attachments, including on origins without Web Crypto.

The server serves the notices under `/assets/vendor/licenses/`.
The standalone bundle also lists them at the end of the file.
