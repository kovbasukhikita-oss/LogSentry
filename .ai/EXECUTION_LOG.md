# LogSentry — Журнал выполнения и ревью (.ai/EXECUTION_LOG.md)

Журнал синхронизации между **Исполнителем (Hydrogen)** и **Архитектором/Ревьюером (Neon)**.
Новые записи добавляются в конец файла в хронологическом порядке.

---

## Формат записи Исполнителя (Hydrogen)

```markdown
### [YYYY-MM-DD HH:MM] HYDROGEN — STEP_ID: <ID>
- **STATUS:** READY_FOR_REVIEW | BLOCKED
- **MODIFIED_FILES:**
  - `path/to/file.py`
- **CHANGES:**
  - Пункт 1 (суть изменения)
  - Пункт 2
  - Пункт 3
- **GATE_CMD:** `python scripts/check_gate.py`
- **EXIT_CODE:** 0 | 1
- **GATE_OUTPUT (last 30 lines):**
```text
<последние 30 строк вывода или полный traceback при BLOCKED>
```
```

## Формат вердикта Архитектора (Neon)

```markdown
### [YYYY-MM-DD HH:MM] NEON — STEP_ID: <ID>
- **VERDICT:** APPROVED | REJECTED | SPEC_UPDATED
- **CHECKS:** `git status`, `git diff`, `ALLOWED_FILES`, тесты, Air-Gapped, зависимости, `GATE_CMD`
- **NOTES:** <краткое резюме; при REJECTED — точные файлы, строки и минимальный фикс>
- **NEXT_ACTION:** <команда `git commit` при APPROVED или указание Исполнителю>
```

---

## Записи спринта

_Журнал инициализирован. Записей пока нет._
