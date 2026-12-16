---
{
  "schema": "wellmanifest.docs/document/v1",
  "id": "sso-profile",
  "title": "Profil SSO dla dostawcy tożsamości i portalu",
  "owner": "wellmanifest/sso",
  "version": 1,
  "status": "draft",
  "kind": "information",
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

# Profil SSO dla dostawcy tożsamości i portalu

<!-- docs:section purpose -->
## Cel

Ten profil opisuje, jakie dowody powinien zebrać zespół przed przyjęciem
integracji typu PersonAuth. Obejmuje rejestrację portalu, próbę logowania,
utworzenie sesji i obserwowalność obu stron. Wersja 1 ma status kandydata.
Wynik oceny nigdy nie udziela uprawnień użytkownikowi ani agentowi.

<!-- docs:section scope -->
## Zakres

Obowiązuje dla portalu WWW z backendem i jednego zarejestrowanego adresu
powrotu w danym środowisku. Osobny manifest opisuje każdy portal i każdą
próbę. Dostawca zachowuje własną bazę oraz klucze, portal jedynie własną
sesję aplikacyjną. Role wynikają z konfiguracji wdrożenia.

[Auth Lifecycle](https://github.com/wellmanifest/auth-lifecycle/blob/0befb15800a8668520d8f61ee0ba2d5d6885aee9/docs/FEDERATION.md)
definiuje profil federacji. Przedłużanie oraz cofanie uprawnień należy do
[Authority Lifecycle](https://github.com/wellmanifest/authority-lifecycle).
Adresy projektów pochodzą ze [Scope](https://github.com/wellmanifest/scope).
Urządzenia bez przeglądarki wymagają osobnego profilu Device Grant.
Dla CLI i Desktop nie kopiuj sesji użytkownika z przeglądarki.

<!-- docs:section evidence -->
## Podstawa

Zastosuj [OAuth Security BCP](https://www.rfc-editor.org/rfc/rfc9700.html),
[PKCE](https://www.rfc-editor.org/rfc/rfc7636.html) oraz
[walidację ID Token](https://openid.net/specs/openid-connect-core-1_0.html#IDTokenValidation).
Pliki [schematu](../../models/sso.schema.json) i [polityki](../../models/sso.policy)
określają format oraz warunki tego węższego profilu. [Przypadki testowe](../analysis/sso-cases.md)
ilustrują różnicę między deklaracją a obserwacją.

<!-- docs:section content -->
## Procedura

### Rejestracja i zgoda

1. Operator portalu zgłasza organizację, środowisko, nazwę klienta, kontakt,
   domenę, pełny adres HTTPS powrotu i minimalne zakresy wraz z uzasadnieniem.
   Potwierdź kontrolę domeny metodą zatwierdzoną przez właściciela.
2. Zapisz zgłoszenie jako oczekujące. Powiadom administratora jeden raz na
   identyfikator zgłoszenia. Ponowienie po błędzie poczty nie duplikuje
   wpisu. E-mail zawiera odnośnik do panelu, bez kodu i bez funkcji zatwierdzania.
3. Niezależny administrator weryfikuje powiązanie klienta, domeny i zakresów.
   Dopiero akceptacja pozwala aktywować klienta. Po zmianie adresu lub
   zwiększeniu zakresów ponów przegląd. Cofnięcie blokuje nowe sesje i uruchamia
   procedurę unieważnienia istniejących sesji oraz oddzielnych zgód.
4. Odseparuj środowiska. Zmiany DNS i hostingu wykonuj według
   [Plesk](https://github.com/wellmanifest/plesk) z zatwierdzonym planem,
   odczytem stanu i możliwością wycofania. Porównaj stan każdego serwera
   autorytatywnego. Nie zapisuj danych dostępowych w manifeście.

### Reguły obowiązkowe dla próby wzorcowej

| Reguła | Co trzeba wykazać |
|---|---|
| SSO-REG-001 | Identyfikator portalu odpowiada aktywnemu, zaakceptowanemu klientowi. |
| SSO-REDIRECT-002 | Adresy w rejestrze, portalu i transakcji są identyczne. Host portalu jest odrębny od wystawcy. |
| SSO-SCOPE-003 | Zapytanie zawiera openid oraz tylko zatwierdzone zakresy. |
| SSO-CODE-004 | Użyto kodu jednorazowego i zweryfikowano PKCE S256 po stronie serwera. |
| SSO-BROWSER-005 | Stan jest powiązany z inicjującą sesją. Przeniesienie wymaga świeżej zgody. |
| SSO-TOKEN-006 | Zweryfikowano podpis, czas, wystawcę, odbiorcę, nonce i powiązanie podmiotu. |
| SSO-SESSION-007 | Portal utworzył nową sesję. Ciasteczko jest tylko dla hosta, Secure, HttpOnly, SameSite Lax lub Strict. |
| SSO-GRANT-008 | Projekt ma własny zakres. Działania wymagają oddzielnej zgody. |
| SSO-RISK-009 | Oceniono tę samą wersję. Brak ostrzeżenia i otwartego incydentu. Zamknięcie wymaga przeglądu właściciela. |
| SSO-UX-010 | Portal docelowy jest widoczny przed wpisaniem danych. Formularze wysyłają dane wyłącznie przez POST. |
| SSO-TRACE-011 | Wszystkie cztery etapy mają ten sam losowy identyfikator próby. |
| SSO-AUDIT-012 | Chroniony kanał, trwała kolejka, redakcja, idempotencja, cztery odrębne potwierdzenia i brak zaległości. |

### Przebieg i sytuacje wyjątkowe

```text
Portal         start ───────────────► IdP
                 │                    │ weryfikacja klienta i sesji
                 │                    ▼
Portal         callback ◄──────────── IdP
                 │ kod + kontrola transakcji
                 ▼
Portal         decyzja o sesji ─────► odrębna kontrola prawa do akcji
```

Portal generuje świeży stan, nonce i weryfikator dla każdej próby. Zapisuje je
po stronie serwera z krótkim czasem ważności i usuwa po użyciu. Nie przenoś
linków autoryzacji między profilami. W drugim profilu rozpocznij nową próbę.
Przy przekazaniu między urządzeniami wymagaj powiązania z właściwym klientem,
potwierdzenia na urządzeniu źródłowym, ograniczonego czasu i jednorazowości.
Nie kopiuj ciasteczek, tokenów ani lokalnego magazynu do Twinerd.

Po cichym logowaniu wynik `login_required` kończy bieżącą próbę.
Zaproponuj użytkownikowi jawne rozpoczęcie następnej. Unikaj pętli przekierowań.
Po odmowie dostępu nie odpytuj zasobów zależnych od sesji. Do identyfikacji
używaj zweryfikowanej pary wystawca i podmiot. Adres e-mail może się zmienić.
Stosuj CSRF, limity prób, bezpieczne wygaśnięcie oraz wylogowanie i unieważnienie.
Jeżeli skrypty zawiodą, formularz nadal musi chronić dane przed zapisem w URL.

Przykładowo udostępnienie modelu wymaga oddzielnej decyzji TellMesh dla
właściwego podmiotu, urządzenia, zasobu, czynności, zakresu i czasu.
Sprawdź ją ponownie w momencie wykonania. Nie przyjmuj roli z nagłówka klienta.
Weryfikator SSO nie wykonuje tej kontroli za usługę.

### Audyt i alarm

Każdy producent tworzy zredagowane zdarzenia również przy odmowie.
Utrwalaj rozpoczęcie, wynik dostawcy, obsługę powrotu oraz decyzję portalu.
Gdy przeglądarka przerwie próbę, oznacz brakujący etap jako niezaobserwowany.
Nie dopisuj sukcesu na podstawie czasu, nazwy przeglądarki lub HTTP 200.
Nie umieszczaj kodu, state, nonce, tokenu, ciasteczka, adresu e-mail, IP,
zapytania URL ani nagłówków w materiale dowodowym.

Eksportuj przez chroniony adapter o minimalnym zakresie do UriBus.
Przy awarii zachowaj kolejkę, ponów z tym samym identyfikatorem i sprawdź
potwierdzenie odbiorcy dla konkretnego zdarzenia. Monitoruj wiek zaległości.
Każdy etap ma odrębne potwierdzenie w kolejności start, issuer, callback,
decision. Ślad SSO jest niezależny od sekretów OAuth i identyfikatora żądania.
Ogranicz retencję i dostęp. Sprawdź łańcuch oraz zewnętrznie zachowany skrót.

Po ostrzeżeniu zatrzymaj testy z prawdziwymi kontami i aktywację.
Zapisz godzinę oraz host i ścieżkę bez parametrów. Sprawdź
[raport właściciela](https://search.google.com/search-console/security-issues),
kod, konfigurację, zasoby i przekierowania. Porównaj wersję z dowodami wydania.
Brak danych i zgodne skróty nie zamykają alarmu. Po naprawie lub
udokumentowanym wyjaśnieniu uzyskaj ocenę właściciela i ponów weryfikację
według [procedury Google](https://support.google.com/webmasters/answer/9044101?hl=pl).

<!-- docs:section limitations -->
## Granice oceny

Profil obsługuje hosty DNS zapisane małymi literami, prostą ścieżkę HTTPS
bez portu, zapytania i fragmentu oraz zakresy openid, email i profile.
Przykład reprezentuje kompletną próbę wzorcową. Blokada w tej ocenie
może oznaczać poprawne odrzucenie logowania przez system. Weryfikator
bada spójność deklaracji, nie sprawdza realnych podpisów, aktualności
potwierdzeń ani działania serwerów. Podrobiony komplet deklaracji wymaga
wykrycia przez niezależny audyt źródeł.

<!-- docs:section next_actions -->
## Przyjęcie przez projekt

Zbierz fakty z zaufanego rejestru klientów, kontroli wydania oraz dzienników.
Porównaj każdy identyfikator potwierdzenia ze zdarzeniem w odbiorniku.
Brakujący dowód pozostaw jako brak. Uruchom [procedurę](../README.md).
Kod 2 oznacza nieprawidłowy dokument, 1 blokadę, 0 gotowość do przeglądu.
Osobno wymagaj testów odmowy, wygaśnięcia, przerwy w eksporcie, wycofania
zgody oraz niezależnej akceptacji wdrożenia.
