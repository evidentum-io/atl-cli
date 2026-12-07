# SIG-1: Проверка подписи Ed25519 контрольной точки в atl-cli и публикация открытого ключа журнала

## Metadata

- **Status**: DRAFT
- **Author**: Dmitrii Zatona <dmitrii@zatona.dev>
- **Created**: 2026-12-07
- **Blocked By**: None
- **Репозитории** (одна задача по решению владельца 07.12.2026; части выполняются раздельно, в порядке A → B → C):
  A — `atl-billing-proxy`, B — `atl-cli` (код и README), C — `evidentum-web` (клиентская документация API).

> **CONSTRAINT**: ни один создаваемый файл не превышает 500 строк. Новая логика — в новых модулях
> (`atl-cli/src/verify/log_key.rs`, `atl-billing-proxy/src/log_key.rs`, каждый до ~150 строк). Уже
> превышающие предел файлы (`single.rs` 1255, `args.rs` 1016, `json.rs` 2120, `human.rs` 2135,
> `commands/verify.rs` 651, прокси `config.rs` 1767, `server.rs` 1471) получают минимальные правки
> подключения и не делятся в этой задаче.

## 1. Overview

`atl-cli` проверяет хеш, доказательство включения и якоря, но подпись Ed25519 контрольной точки не
проверяет: ключ журнала передать нельзя, `verify_single` (`src/verify/single.rs:686`) вызывает
`verify_receipt_with_options` без ключа. Задача: CLI принимает закреплённый открытый ключ журнала и
проверяет подпись по ATL §5.2 («Verify Checkpoint Integrity», I-D); Evidentum публикует свой ключ по
публичному адресу клиентского API; README и документация API описывают адрес и флаг.

## 2. Scope

**In scope**: A — маршрут `GET /v1/log-key` в прокси и переменная `ATL_LOG_PUBLIC_KEY`; B — флаг
`--log-key`, проверка подписи в одиночном и пакетном режиме, статус подписи в выводе, README; C — адрес
ключа и флаг в `Documentation.tsx`.

**Out of scope**: загрузка ключа самим CLI (SIG-1.BEH-6); несколько ключей и ротация; `sig_alg` и
witness-якоря v2.1; правки `atl-core` и `atl-server`; построчный статус подписи в человекочитаемом
пакетном выводе (отказ подписи там виден по `reason_code`, если он первый по SIG-1.BEH-3); подсказки доверия
(`trust_hint`) — подпись не якорь доверия.

## 3. Impact Analysis / Related Files

| Файл | Изменение |
|------|-----------|
| A `src/log_key.rs` (новый) | разбор SIG-1.FMT-2, `key_id` (SIG-1.INV-1), обработчик SIG-1.BEH-7 |
| A `src/config.rs` | поле с разобранным ключом; чтение `ATL_LOG_PUBLIC_KEY` в `from_env`; ключ в `test_config*` |
| A `src/server.rs` | маршрут вне `guarded_routes`, рядом с `internal_routes` (без auth/billing/ownership) |
| B `src/verify/log_key.rs` (новый) | разбор SIG-1.FMT-1 для clap, отображение `SignatureStatus` → строка (SIG-1.BEH-4) |
| B `src/cli/args.rs` | поле `log_key` в `VerifyArgs` с парсером из `log_key.rs` |
| B `src/verify/single.rs`, `src/verify/batch.rs`, `src/commands/verify.rs` | ключ передаётся в `verify_single`; с ключом — `verify_receipt_with_key_and_options` |
| B `src/output/json.rs`, `src/output/human.rs` | поле/строка статуса подписи |
| B `README.md` | раздел «Trust material»: флаг `--log-key` и адрес ключа |
| C `resources/js/Pages/ApiKeys/Documentation.tsx` | адрес ключа в списке методов; флаг в блоке про atl-cli |

Переиспользуется: `atl_core::{verify_receipt_with_key_and_options, SignatureMode::Require,
SignatureStatus, CheckpointVerifier::from_bytes, compute_key_id}`; существующий
`ReasonCode::CheckpointSignatureInvalid` и маршрут `classify_core_error(SignatureFailed)` →
опровержение (`single.rs:478`). Новых кодов причины и вариантов `CliError` нет.

## 4. Cleanup & Deprecation

Удалять нечего. Путь без ключа — не fallback, а поведение по умолчанию из примечания §5.2 («Even if
the checkpoint signature cannot be verified (unknown key), the receipt MAY still be valid…»).

## 5. Business Logic

Решения:
- **Имя адреса `/v1/log-key`**: термин I-D «Log Operator's public key» и имя флага CLI; голое `/v1/key`
  путается с ключами API, которым посвящена та же страница документации.
- **Источник ключа у прокси — конфиг** (`ATL_LOG_PUBLIC_KEY`): у `atl-server` нет HTTP-маршрута ключей
  (`get_public_keys` — только gRPC с авторизацией между узлами, `src/api/router.rs` его не монтирует),
  а прокси говорит с сервером по HTTP; держать в прокси приватный seed (`ATL_SIGNING_KEY_PATH`, 32 байта)
  недопустимо. `key_id` прокси вычисляет сам, отдельно не задаётся.
- **CLI — только явный ключ**: §«Key Management and Trust» — ключ журнала есть trust material «obtained
  out of band», а «discovery mechanisms — URLs, well-known paths… never confer trust». Ключ, скачанный при
  каждой проверке у того же оператора, что выдал квитанцию, ничего не закрепляет. Пользователь получает
  ключ один раз (curl) и передаёт его явно.

Вердикт с ключом (§5.2 шаг 2: подпись проверяется под ключом, `key_id` MUST равняться SHA-256 ключа;
шаги 1–3 решают валидность): подпись прошла → вердикт решают якоря, как сейчас; не прошла (включая
несовпадение `key_id`) → `invalid`. Без ключа — ничего не меняется.

## 6. Interfaces

- **A**: `GET https://api.evidentum.io/v1/log-key` → `200`, `Content-Type: application/json`, тело
  `{"key":"base64:<44 символа>","key_id":"sha256:<64 hex>","sig_alg":"ed25519"}` (имена членов — как у
  ключа в Witness Policy Statement I-D). Идемпотентен, без состояния.
- **B**: `atl-cli verify <source> <receipt> --log-key base64:<44 символа>`; JSON одиночного режима —
  `verification.checkpoint_signature`, когда `verification` — объект; JSON пакета — `items[].checkpoint_signature`.

## 6.5 Identifiers & Boundary Classes

- `SIG-1.FMT-1` значение `--log-key` — `base64:` + стандартный base64 (RFC 4648 §4, с padding, без
  пробелов) 32 байт открытого ключа Ed25519; ровно 51 символ.
- `SIG-1.FMT-2` значение `ATL_LOG_PUBLIC_KEY` в прокси — тот же текстовый вид, что SIG-1.FMT-1.
- `SIG-1.INV-1` `key_id` = `sha256:` + строчный hex SHA-256 от 32 байт ключа; в прокси и CLI он
  вычисляется из ключа и нигде не задаётся отдельно.
- `SIG-1.BEH-1` без `--log-key` проверка идёт прежним вызовом; статус подписи `not_checked`; статус,
  `reason_code` и код выхода не отличаются от версии до задачи.
- `SIG-1.BEH-2` с `--log-key` ядро вызывается с ключом в `SignatureMode::Require` (`skip_anchors`
  прежний); при `SignatureStatus::Verified` статус подписи `verified`, вердикт решают якоря, как без ключа.
- `SIG-1.BEH-3` с `--log-key` при `Failed` или `KeyMismatch` статус подписи `failed`, вердикт `invalid`,
  код выхода 1; `reason_code` — по существующему приоритету `SingleVerificationResult::receipt_refutation`
  (сначала хеш источника, затем первое опровержение ядра), `checkpoint_signature_invalid` — когда отказ
  подписи первый по этому порядку. При `Skipped` (ядро завершило проверку до подписи) статус подписи
  `not_checked`, вердикт и `reason_code` — прежние.
- `SIG-1.BEH-4` статус подписи выводится: JSON — строка `verified` / `failed` / `not_checked` в полях из
  раздела 6 (`null` у элемента пакета без результата проверки; `verification: null` одиночного режима
  сохраняется как до задачи); человекочитаемый одиночный вывод — ровно одна из строк
  `Checkpoint signature: verified`, `Checkpoint signature: FAILED (does not verify under --log-key)`,
  `Checkpoint signature: not checked (no --log-key)`, `Checkpoint signature: not checked (verification
  stopped before signature check)` (SIG-1.BEH-3, `Skipped`). Строки берутся из одной функции
  отображения в `src/verify/log_key.rs`.
- `SIG-1.BEH-5` в пакетном режиме один ключ применяется к каждой квитанции пакета.
- `SIG-1.BEH-6` CLI не обращается к сети за ключом; единственный источник ключа — `--log-key`.
- `SIG-1.BEH-7` прокси отвечает на `GET /v1/log-key` телом из раздела 6 по ключу из SIG-1.FMT-2 без
  обращения к `atl-server`; запрос без заголовков ключа API обслуживается, баланс не списывается, слои
  auth/billing/ownership не вызываются.
- `SIG-1.BEH-8` README atl-cli и `Documentation.tsx` называют адрес `https://api.evidentum.io/v1/log-key`
  (база только `https://api.evidentum.io/v1`), флаг `--log-key`, бесплатность и отсутствие авторизации,
  и что ключ закрепляется один раз, а не скачивается при каждой проверке.
  Ограничение: проверка идёт под одним указанным ключом; квитанция, подписанная другим ключом журнала (например, после будущей смены ключа), под ним не пройдёт, и это не означает её абсолютной невалидности.
- `SIG-1.ERR-1` значение `--log-key` не по SIG-1.FMT-1, не открытый ключ Ed25519
  (`CheckpointVerifier::from_bytes` отказал) или флаг повторён → ошибка аргументов до любой проверки,
  код выхода 2.
- `SIG-1.ERR-2` `ATL_LOG_PUBLIC_KEY` отсутствует или не по SIG-1.FMT-2 → прокси не стартует
  (`ConfigError` с именем переменной, без значения в тексте ошибки).

### Boundary classes: SIG-1.FMT-1

| Class | Example | Decision | Error |
|-------|---------|----------|-------|
| canonical | `base64:` + 43 символа + `=` | accept | — |
| case | `BASE64:...` (регистр префикса) | reject | SIG-1.ERR-1 |
| whitespace | пробел или перевод строки по краю или внутри | reject | SIG-1.ERR-1 |
| alt-spelling | без префикса, hex, PEM, DER, base64url, без padding, ненулевые хвостовые биты | reject | SIG-1.ERR-1 |
| leading-zeros-sign | значение не число | n/a | — |
| empty | `""`, `base64:` | reject | SIG-1.ERR-1 |
| null-vs-absent | флаг не указан → SIG-1.BEH-1 | accept | — |
| unknown-fields | у скаляра нет полей | n/a | — |
| duplicate-fields | `--log-key` дважды | reject | SIG-1.ERR-1 |
| field-order | у скаляра нет полей | n/a | — |
| wrong-type | путь к файлу или JSON-ответ `/v1/log-key` целиком | reject | SIG-1.ERR-1 |
| range | 32 байта, не являющиеся открытым ключом Ed25519 | reject | SIG-1.ERR-1 |
| fractional | значение не число | n/a | — |
| non-ascii | кириллическая `А` в base64 | reject | SIG-1.ERR-1 |
| encoding | аргумент не UTF-8 | reject | SIG-1.ERR-1 |
| length | декодируется не в 32 байта | reject | SIG-1.ERR-1 |

### Boundary classes: SIG-1.FMT-2

| Class | Example | Decision | Error |
|-------|---------|----------|-------|
| canonical | `base64:` + 43 символа + `=` | accept | — |
| case | `BASE64:...` | reject | SIG-1.ERR-2 |
| whitespace | пробел или перевод строки по краю или внутри | reject | SIG-1.ERR-2 |
| alt-spelling | без префикса, hex, PEM, base64url, без padding, ненулевые хвостовые биты | reject | SIG-1.ERR-2 |
| leading-zeros-sign | значение не число | n/a | — |
| empty | `ATL_LOG_PUBLIC_KEY=` | reject | SIG-1.ERR-2 |
| null-vs-absent | переменная не задана | reject | SIG-1.ERR-2 |
| unknown-fields | у скаляра нет полей | n/a | — |
| duplicate-fields | у переменной окружения одно значение | n/a | — |
| field-order | у скаляра нет полей | n/a | — |
| wrong-type | путь к файлу ключа | reject | SIG-1.ERR-2 |
| range | 32 байта не точка Ed25519 (прокси не проверяет; ловит гейт G2) | accept | — |
| fractional | значение не число | n/a | — |
| non-ascii | кириллическая `А` в base64 | reject | SIG-1.ERR-2 |
| encoding | значение не UTF-8 | reject | SIG-1.ERR-2 |
| length | декодируется не в 32 байта | reject | SIG-1.ERR-2 |

## 7. Модель отказов и завершение

- **Среда**: atl-cli — локальный процесс (macOS/Linux), без хранилища; прокси — продакшн за
  `api.evidentum.io`, ключ читается из окружения один раз на старте.
- **Отказы и реакции**: неверный ввод ключа CLI — безопасный отказ (SIG-1.ERR-1); подпись не прошла —
  вердикт `invalid` (SIG-1.BEH-3); нет или неверен конфиг прокси — прокси не стартует, ручное исправление
  (SIG-1.ERR-2). Сочетания сбоев — n/a: новых состояний и сетевых вызовов нет.
- **Граница гарантий**: CLI гарантирует проверку под переданным ключом, не подлинность самого ключа;
  совпадение опубликованного ключа с `signing.key` сервера проверяют сверка до выкатки и гейт G2
  (раздел 10), не код.
- **Статическая приёмка кода**: пункты раздела 8 кроме G1–G3. **Допуск к выпуску**: G1–G3 (раздел 10).

## 8. Acceptance Criteria

- [ ] Квитанция с подписью под тестовым ключом и `--log-key` этого ключа: `checkpoint_signature`
  `verified`, статус и код выхода — как у той же квитанции без флага (SIG-1.BEH-2, SIG-1.BEH-4).
- [ ] Та же квитанция с испорченным байтом подписи, и отдельно — с `--log-key` другого ключа: `failed`,
  `invalid`, `checkpoint_signature_invalid`, код 1 (SIG-1.BEH-3).
- [ ] Без флага вывод JSON совпадает с выводом до задачи, кроме нового поля `not_checked` в объекте
  `verification` (`verification: null` остаётся `null`); статус и код выхода прежние на всех квитанциях
  `test_data/` (SIG-1.BEH-1).
- [ ] Пакет с ключом: каждый элемент несёт `checkpoint_signature`; элемент с испорченной подписью —
  `invalid` (SIG-1.BEH-4, SIG-1.BEH-5).
- [ ] Каждая строка `reject` таблицы SIG-1.FMT-1 даёт код 2 до хеширования источника (SIG-1.ERR-1).
- [ ] Прокси: `GET /v1/log-key` без заголовков ключа API — `200` и тело раздела 6 с `key_id` по
  SIG-1.INV-1; баланс тестового арендатора не изменился (SIG-1.BEH-7).
- [ ] Прокси: каждая строка `reject` таблицы SIG-1.FMT-2 даёт `ConfigError` (SIG-1.ERR-2).
- [ ] В CLI нет сетевого кода, связанного с ключом (SIG-1.BEH-6); README и `Documentation.tsx` содержат
  сведения SIG-1.BEH-8.
- [ ] Ни один созданный файл не превышает 500 строк; `cargo fmt --check`, `cargo clippy`,
  `cargo test --no-fail-fast` по изменённому крейту чисты.

## 9. Test Plan

- **Unit (atl-cli, `log_key.rs`)**: по тесту на каждую строку таблицы SIG-1.FMT-1, например
  `should_reject_log_key_when_base64url_alphabet`; `should_map_key_mismatch_to_failed`.
- **Unit (прокси, `log_key.rs`)**: строки таблицы SIG-1.FMT-2; `should_compute_key_id_as_sha256_of_key`.
- **Integration (atl-cli, `assert_cmd`)**: SIG-1.BEH-1–SIG-1.BEH-5 и SIG-1.ERR-1 по пунктам раздела 8, например
  `should_report_failed_when_signature_byte_altered`. Фикстура — `test_data/receipts/valid/document.pdf.atl`,
  переподписанная в тесте фиксированным seed (dev-зависимость `ed25519-dalek` той же мажорной линии, что
  у `atl-core`; `key_id` по `compute_key_id`, blob — `Checkpoint::to_bytes`). Без сети, без времени.
- **Integration (прокси, роутер через `tower::ServiceExt`)**: `should_serve_log_key_without_api_key`,
  `should_not_charge_for_log_key`.

## 10. Risks & Rollout

- Порядок: **A** (задать `ATL_LOG_PUBLIC_KEY` = открытый ключ, выведенный из `signing.key` сервера; до
  запуска прокси с маршрутом сверить `key_id` настроенного значения по SIG-1.INV-1 с `key_id` свежей
  продакшн-квитанции — так отсекается ошибочно заданный seed; затем выкатить прокси) → **G2** → **B** (README в том же изменении, релиз atl-cli) → **G3** → **C**.
- **G1**: CI зелёный в каждом изменённом репозитории. **G2**: `curl https://api.evidentum.io/v1/log-key`
  без ключа API — `200`, `key_id` равен `key_id` свежей продакшн-квитанции. **G3**: выпущенный atl-cli с
  `--log-key` из G2 на свежей продакшн-квитанции даёт `verified`.
- Риск: ротация ключа — старые квитанции с новым ключом получат `invalid` (SIG-1.BEH-3); флаг держит один
  ключ. Откат: откат релиза прокси/CLI, данных нет.

## 11. Open Questions

- Нет блокирующих. На решение владельцу: (1) несовпадение `key_id` трактуется как неверная подпись
  (`invalid`), а не «ключа для этой квитанции нет» — буквальное чтение §5.2 шаг 2; (2) ротация ключа вне
  задачи.
