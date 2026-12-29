# Contributing to NetDoctor

Thanks for helping make domain health checks clearer.

## Ground rules

- Only check domains the user provides. No port scanning, no intrusive probing, no credential testing. Ever.
- Every new check needs an offline test with mocked network responses.
- Every finding needs a clear English fix, with a copy-paste record where one applies.
- Zero runtime dependencies is a feature. Please keep it that way.
- Short timeouts and one request at a time. Be kind to other people's servers.

## Development

```bash
git clone https://github.com/solohackerzorg/netdoctor.git
cd netdoctor
python -m pytest -q
python -m netdoctor example.com
```

## Pull requests

Keep them focused: one check or one fix per PR, with tests. Explain what the check catches and how a domain owner fixes it. Screenshots of terminal output are welcome for display changes.
