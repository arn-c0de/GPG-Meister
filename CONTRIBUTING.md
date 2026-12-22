# Contributing to GPG Meister

Contributions are welcome. Please follow the project [Code of Conduct](CODE_OF_CONDUCT.md) when participating in issues, pull requests, translation work, documentation, or other project communication.

## Languages

English (`en`) and German (`de`) are complete. Spanish (`es`), French (`fr`), and Turkish (`tr`) are partially translated and need help; run `python scripts/translation_coverage.py` for current numbers. Languages are tracked in [issue #1](https://github.com/arn-c0de/GPG-Meister/issues/1).

Catalogs live in `src/gpg_meister/i18n/` as Qt `.ts` files, one per language code, with `en.ts` as the base. The app offers every language that has a compiled `.qm` file there.

1. **Pick the catalog.** To extend a language, open its `<code>.ts`. To add one, copy `en.ts` to `<code>.ts` and set the `language` attribute on the `<TS>` element.
2. **Add the missing strings.** A partial catalog only contains the entries translated so far. Copy each missing `<message>` block from `en.ts` into the `<context>` of the same name and fill in its `<translation>`. Leave `<source>` untouched; it is the lookup key.
3. **Check coverage.** `python scripts/translation_coverage.py` prints a table per language.
4. **Compile.** `uv sync --extra dev`, then `python scripts/build_translations.py` writes the `.qm` files. It refuses catalogs with entries marked `type="unfinished"`.
5. **Verify in the app.** `uv run gpgmeister`, choose the language in Settings, and look at the screens you translated.
6. **Commit both files**, the `.ts` and the `.qm`.

Keep security terms precise, do not weaken warnings or delete confirmations, and add a `terms_<language>.md` glossary when needed.

## UI and Design

Small voluntary UI/UX improvements are tracked in [issue #2](https://github.com/arn-c0de/GPG-Meister/issues/2).

Useful contributions include cleaner spacing, better layout behavior, clearer feedback, accessibility improvements, and a more consistent visual hierarchy. Larger redesign ideas should be discussed in issue #2 first.

## Development

Use the existing development workflow:

```bash
uv sync --extra dev
uv run pytest
uv run ruff check .
uv run mypy
```

Keep changes focused. Security-sensitive code, cryptography, vault handling, GPG process handling, and key deletion flows require extra review and focused tests. The [documentation](docs/index.md) maps each source package to a page; report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Hall of Fame

Contributors who add, maintain, or significantly review language support or UI improvements are listed here.

<table>
  <tr>
    <th>Contributor</th>
    <th>Area</th>
    <th>Notes</th>
  </tr>
  <tr>
    <td>
      <a href="https://github.com/arn-c0de">
        <img src="https://github.com/arn-c0de.png?size=64" width="48" height="48" alt="arn-c0de avatar"><br>
        arn-c0de
      </a>
    </td>
    <td>Project maintainer</td>
    <td>English and German baseline</td>
  </tr>
</table>

To be added, include your preferred name, contribution area, optional profile link, and optional avatar URL in the pull request.

## Pull Request Checklist

- The change has a clear purpose.
- Tests or manual verification steps are included.
- UI text is in English unless the change is specifically for translations.
- Translation work follows the terminology guidance above.
- No private keys, passphrases, secrets, or personal key material are committed.
