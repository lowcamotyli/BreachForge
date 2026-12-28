# HACCP Pilot — Raport z testu bezpieczeństwa backendu

**Cel:** `Flows-Forge/haccp-pilot-v03` — backend Supabase (PostgREST + GoTrue + Storage + Edge Functions)
**Środowisko testu:** pełny stack Supabase postawiony lokalnie (`127.0.0.1:55421`), skanowany przez BreachForge. **Zero kontaktu z produkcją.**
**Autoryzacja:** właściciel kodu, pełna zgoda.
**Data:** 2026-12-28

---

## 1. Werdykt

Na warstwach, które dało się zmierzyć, **postawa jest mocna** — anon nie jest jedyną barierą, wbrew pierwotnej hipotezie, ale **dwa istotne obszary pozostały nieprzetestowane** i to tam leży realne ryzyko.

| Warstwa | Wynik | Pewność |
|---|---|---|
| Dostęp anon (niezalogowany) | Zablokowany: 401 + RLS na wszystkich tabelach | **Wysoka** (zmierzone) |
| RLS na tabelach | ON na 84/84; tylko 2 tabele referencyjne `USING(true)` | **Wysoka** (zmierzone) |
| Policy zapisu | 0 policy bez `WITH CHECK` (brak trywialnej eskalacji) | **Wysoka** (zmierzone) |
| Admin-RPC (SECURITY DEFINER) — sprawdzone | Egzekwują `ADMIN_FORBIDDEN` dla zwykłego usera | **Średnia** (próbka 29/163) |
| Admin-RPC przyjmujące parametry | **Nieprzetestowane** (134 funkcje, brak danych 2 tenantów) | **Brak** |
| Edge Functions `verify_jwt=false` | **Nieprzetestowane** (nie bootują lokalnie) | **Brak** |

---

## 2. Co zmierzono (dowody)

### 2.1 Warstwa danych — szczelna
- **RLS ON na 84/84 tabel** public. Klasy podatności #1 w Supabase (RLS wyłączone + GRANT) **nie ma**.
- Jedyne permisywne `USING(true) SELECT`: `plans` (authenticated) i `checklists_templates` (public) — dane referencyjne, dawały anonowi 200. Do potwierdzenia, że nie zawierają danych wrażliwych.
- **0 policy INSERT/UPDATE/ALL bez `WITH CHECK`** → brak trywialnego wstawiania/podmiany cudzych wierszy.

### 2.2 Anon — konsekwentnie odrzucany
~1900 sond ataku (JWT-tampering `kid` SQLi, claim escalation, header injection, replay, stale session, token swap) na 86 tabelach → **wszystkie 401** `permission denied` / `PGRST301`. Anon nie przechodzi.

### 2.3 Admin-RPC — strzeżone (próbka)
Jako świeżo zarejestrowany `user_a` (nie-admin): `admin_platform_admins_list`, `admin_venues_list`, `admin_dashboard_stats` → `ADMIN_FORBIDDEN`. Funkcje bezargumentowe (`get_owner_group_venues`, `is_platform_admin`, `venue_gate`) → poprawnie puste/`false`/`none`. Sweep 163 funkcji: 19 jawnie `ADMIN_FORBIDDEN`, 8 wykonanych-ale-pustych, 134 wymagają parametrów (niesprawdzalne bez danych).

---

## 3. Realne ryzyko — obszary NIEPOKRYTE

### 3.1 134 funkcje SECURITY DEFINER z parametrami — BOLA/privesc
Funkcje typu `admin_venue_suspend`, `admin_payment_mark_paid`, `admin_subscription_set_plan`, `admin_reset_employee_pin` mają EXECUTE dla `authenticated` i omijają RLS (SECURITY DEFINER). Sprawdzone bezargumentowo pilnują admina, ale **nie zweryfikowano, czy przy podaniu ID cudzego tenanta egzekwują własność/rolę**. To klasyczny wektor: zarejestruj się sam → wywołaj akcję admina na cudzym venue.
**Test wymaga:** zasiania 2 tenantów z danymi i różnicowego sweepu z cudzymi ID.

### 3.2 Edge Functions `verify_jwt=false` — powierzchnia bez JWT
Osiągalne bez żadnego tokenu: `ops-diag`, `report-file-url`, `audit-pack-build`, `billing-invoice-upload`, `notify-dispatch-internal`, `billing-*-internal`, `public-menu`, `billing-p24-ipn`. Część celowo publiczna (webhooki p24, public-menu), ale `ops-diag`, `report-file-url` (generuje podpisane URL-e do plików), `audit-pack-build`, `*-internal` bez JWT to kandydaci na nieautoryzowany dostęp/abuse, jeśli nie mają własnej kontroli (sekret/podpis).
**Test wymaga:** naprawienia bootowania edge-runtime lokalnie (env/secrets/import map) i ostrzelania każdej funkcji bez i z JWT zwykłego usera.

---

## 4. Ustalenia o samym narzędziu BreachForge (osobne od HACCP)

Skan ujawnił defekty w BreachForge (`lowcamotyli/breachforge`):

1. **KRYTYCZNE — false positives omijające proof-gate.** Validator `sensitive_exposure` wygenerował **66 findings „high"** na endpointach, które zwróciły **401 bez danych**. „Dowód" dopasowuje wzorce `token`/`credential` w całym evidence (w tym w *request* sondy: `Bearer`, `token_source`), nie w zwróconych danych. `proof_hash="generic"`, `leak_source.confidence=0.7`, a finding zapisany na 0.85. Dla narzędzia „proof-first" to podważa rdzeń.
2. Dispatcher gubi drugą falę zadań — 151/2055 utknęło `pending` (kolejki rq puste, workery idle), skan nie przechodzi do `validate`.
3. Dryf migracji Alembic vs modele (`scans.policy`, `attack_tasks.parent_task_id`) — oryginalne `POST /scans` też by się wywaliło. *(naprawione lokalnie przez odtworzenie schematu z modeli)*
4. `SpecImporter.parse_openapi` wywala się na `@dataclass(slots=True)`.
5. Reguła `race_advanced` robi leniwy ORM-load w sync-kodzie → crash na asyncpg. *(naprawione — commit na branchu dev)*

---

## 5. Rekomendacje

**HACCP pilot:**
- Dokończyć test faza 2: zasiać 2 tenanty, różnicowy sweep 134 funkcji param. z cudzymi ID.
- Zweryfikować własną kontrolę autoryzacji w edge functions `verify_jwt=false` (zwł. `report-file-url`, `audit-pack-build`, `ops-diag`, `*-internal`).
- Potwierdzić, że `plans`/`checklists_templates` nie zawierają danych wrażliwych.

**BreachForge:**
- Naprawić validator `sensitive_exposure`: dowód tylko z danych w *response body* przy statusie 2xx; wykluczyć echo requestu.
- Naprawić dispatcher (orphaned follow-up tasks) i dryf migracji.
