---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "sso-cases",
  "title": "Czego dowodzi powrót z kodem OAuth?",
  "owner": "wellmanifest/sso",
  "version": 1,
  "status": "draft",
  "kind": "analysis",
  "created": "2026-12-16",
  "updated": "2026-12-16",
  "review_after": "2027-01-16",
  "scope": "repository",
  "source_revision": "a20efdddc1250979a652b3c441f06d3ae73d1365",
  "affected_repositories": [
    "wellmanifest/sso"
  ],
  "evidence": [
    "repo://wellmanifest/sso/models/sso.policy",
    "repo://wellmanifest/sso/models/incident.json",
    "repo://wellmanifest/sso/events/sso.jsonl",
    "repo://wellmanifest/sso/operations/test_sso.py",
    "repo://wellmanifest/sso/models/example.json"
  ]
}
---

# Czego dowodzi powrót z kodem OAuth?

<!-- docs:section question -->
## Pytanie

Czy kod na powrocie i odpowiedź HTTP 200 wystarczają do potwierdzenia sesji
oraz zgody na operację?

<!-- docs:section scope -->
## Zakres

Badanie dotyczy dwunastu reguł profilu SSO. Przykłady syntetyczne odtwarzają
rodzaje problemów spotkane podczas integracji PersonAuth z portalami.
Wszystkie domeny, ślady i potwierdzenia w przykładach są testowe.

<!-- docs:section method -->
## Metoda

Dla każdej reguły zmień pojedynczą cechę przykładu bazowego i porównaj
dokładny kod odmowy. Powtórz ocenę dla niepełnego zestawu dowodów.
Odtwórz dwa przebiegi PLAN i sprawdź każdy wpis przy użyciu walidatora Logs.
Wykonaj również próbę zmiany poprzedniego skrótu i dodania pól z danymi.

<!-- docs:section evidence -->
## Dowody

[Wektory testowe](../../operations/test_sso.py), [zasady](../../models/sso.policy),
[przykład bazowy](../../models/example.json), [incydent](../../models/incident.json)
i [zdarzenia](../../events/sso.jsonl) mają skróty w
[manifeście Report](sso-cases.report.json). Procedurę odtworzenia zawiera
[indeks](../README.md).

<!-- docs:section facts -->
## Wyniki

| Przypadek | Obserwacja |
|---|---|
| Komplet deklaracji i świeże potwierdzone przekazanie | Oba warianty trafiają jedynie do przeglądu. |
| 44 pojedyncze zmiany w 12 regułach | Każda wywołuje oczekiwaną blokadę. |
| Skopiowany adres, sam kod i niezamknięty alarm | Łącznie sześć blokad obejmuje PKCE, przeglądarkę, sesję, ryzyko, ekran logowania i odbiór zdarzeń. |
| Dwa przebiegi testowe | Osiem wpisów w jednym łańcuchu, dwie niezależne korelacje. |
| Próby naruszenia dziennika | Walidator odrzuca cztery zmiany, również po przeliczeniu skrótu wpisu. |

<!-- docs:section hypotheses -->
## Hipotezy

Zmiana profilu przeglądarki może zmienić dostępną sesję. Nie wyjaśnia sama
w sobie ostrzeżenia reputacyjnego. Widoczna przed formularzem nazwa portalu
może ułatwić użytkownikowi rozpoznanie celu logowania. Wymaga to badania UX.

<!-- docs:section limitations -->
## Ograniczenia

Wynik 12/12 oznacza pokrycie reguł odmowy. Nie jest miarą bezpieczeństwa
produkcji. Zdarzenia PLAN opisują ocenę deklaracji. Nie poświadczają
rzeczywistej dostawy do UriBus ani autentyczności deklaracji. Ten raport
nie określa przyczyny alarmu Google i nie rozstrzyga stanu kont użytkowników.

<!-- docs:section recommendations -->
## Zalecenia

Przed wdrożeniem sprawdź niezależnie konfigurację klienta, utrzymanie sesji,
widoczność odmów i odbiór zdarzeń po awarii. Oddziel próbę uwierzytelnienia
od wykonania działania wymagającego zgody. Zachowaj niekompletny przebieg
jako niekompletny nawet wtedy, gdy później inna próba zakończy się sukcesem.
