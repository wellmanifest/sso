# WellManifest SSO

Profil integracji logowania między dostawcą tożsamości i portalami WWW.
Kandydat 0.1.0 uzupełnia [Auth Lifecycle](https://github.com/wellmanifest/auth-lifecycle/blob/0befb15800a8668520d8f61ee0ba2d5d6885aee9/docs/FEDERATION.md)
o ocenę przepływu, obsługę incydentów i potwierdzanie audytu.
Powstał na podstawie doświadczeń z PersonAuth i TellMesh.

## Jak korzystać

Pakiet profilu zawiera [instrukcję i raport](docs/README.md),
[przykładowy manifest](models/example.json), [schemat](models/sso.schema.json)
i [reguły Policy DSL](models/sso.policy). W zaufanej kopii kompletnego
pakietu, w osobnym środowisku Python 3.11 lub nowszym, wykonaj

```sh
python3 -m pip install -r operations/requirements.txt
python3 -B operations/sso.py models/example.json
python3 -B operations/sso.py models/incident.json
```

Pierwszy przykład zwraca `REVIEW`. Drugi zwraca `BLOCKED` i listę reguł.
Błędny format daje `INVALID`. Każdy wynik ma `authority: none`.
Przed użyciem sprawdź wersję pakietu i dowody u źródeł. Przekazuj wyłącznie
metadane, bez danych osobowych, ciasteczek i tokenów.

## Skąd wziąć dane do manifestu

Najpierw sprawdź konfigurację dostawcy według
[schematu federacji](https://github.com/wellmanifest/auth-lifecycle/blob/0befb15800a8668520d8f61ee0ba2d5d6885aee9/schemas/identity-federation.schema.json).
Następnie zbierz dowody dla jednej próby w jednym środowisku.

| Sekcja | Źródło |
| --- | --- |
| `provider` | Wystawca z `identity-plane/v1` i zatwierdzony wpis w rejestrze klientów. |
| `portal` | Wersja konfiguracji wdrożona w portalu i ustawienia ciasteczka sesji. |
| `flow` | Wyniki kontroli tej transakcji po stronie dostawcy i portalu. |
| `access` | Zakres projektu oraz wymóg osobnego uprawnienia do operacji. |
| `safety` | Ocena wersji, stan incydentu i kontrola formularza. |
| `audit` | Wspólny ślad tej próby, stan kolejki i potwierdzenia odbioru. |

Zbuduj nowy dokument z obserwacji. Nie uzupełniaj luk wartościami z przykładu.
W CI zatrzymaj proces przy każdym kodzie różnym od zera. Po wyniku `REVIEW`
przekaż dowody do niezależnego przeglądu. Przed przyjęciem profilu uruchom
[pełną weryfikację](docs/README.md) w zaufanej kopii repozytorium.
