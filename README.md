# WellManifest SSO

Profil integracji logowania między dostawcą tożsamości i portalami WWW.
Kandydat 0.1.0 uzupełnia [Auth Lifecycle](https://github.com/wellmanifest/auth-lifecycle/blob/0befb15800a8668520d8f61ee0ba2d5d6885aee9/docs/FEDERATION.md)
o ocenę przepływu, obsługę incydentów i potwierdzanie audytu.
Powstał na podstawie doświadczeń z PersonAuth i TellMesh.

## Jak korzystać

Pakiet profilu zawiera [instrukcję i raport](docs/README.md),
[przykładowy manifest](models/example.json), [schemat](models/sso.schema.json)
i [reguły Policy DSL](models/sso.policy). W zaufanej kopii kompletnego
pakietu po zainstalowaniu zależności wykonaj

```sh
python3 -B operations/sso.py models/example.json
python3 -B operations/sso.py models/incident.json
```

Pierwszy przykład zwraca `REVIEW`. Drugi zwraca `BLOCKED` i listę reguł.
Błędny format daje `INVALID`. Każdy wynik ma `authority: none`.
Przed użyciem sprawdź wersję pakietu i dowody u źródeł. Przekazuj wyłącznie
metadane, bez danych osobowych, ciasteczek i tokenów.
