# Profil SSO

1. [Wdrożenie i procedura incydentu](information/sso-profile.md)
2. [Analiza przypadków](analysis/sso-cases.md) i [manifest Report](analysis/sso-cases.report.json)
3. [Schemat manifestu](../models/sso.schema.json), [Policy DSL](../models/sso.policy) i [wersje zależności](../models/dependencies.json)
4. [Przykład do przeglądu](../models/example.json), [przykład blokady](../models/incident.json), [łańcuch Logs](../events/sso.jsonl)

W zaufanym środowisku Python 3.11+ z zależnością wskazaną w
[requirements.txt](../operations/requirements.txt) uruchom z katalogu projektu

```sh
python3 -B operations/sso.py models/example.json
python3 -B operations/sso.py models/incident.json
python3 -B -m unittest discover -s operations
python3 -B operations/verify.py --packs "$HOME/github/wellmanifest"
```

Drugie polecenie powinno zwrócić kod 1. Ostatnie wymaga lokalnych,
niezależnie zweryfikowanych źródeł z pliku zależności oraz indeksu Git.
Nie wykonuj kodu pobranego od audytowanego portalu. Do oceny przekaż wyłącznie
dokument JSON w formacie profilu.
