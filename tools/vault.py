"""Правка личного расписания: зашифрованные записи плюс зашифрованный индекс.

Расписание группы приходит из raspisanie-3bi1 и не шифруется — оно публичное.
Личное лежит здесь:

    my-data.json   {"v": 1, "items": ["<base64>", ...]}
    index.json     {"v": 1, "salt": "<base64>", "index": "<base64>"}

Каждая запись — один или несколько 512-байтных фрагментов со своими векторами.
Короткая запись (<=510 байт UTF-8) занимает один слот (i: int), длинная режется
на несколько слотов (i: [i0, i1, ...]) и склеивается при чтении.

Индекс зашифрован целиком и читается первым: внутри пары «дата — позиция
фрагмента». По нему сайт берёт нужный отрезок и расшифровывает только его,
не трогая остальной файл. Наружу при этом не торчит ни одной даты.

Соль лежит в index.json — он и открывается первым.

Пароль: --password, SCHEDULE_PASSWORD, .env рядом с репозиторием или спросим.

    python tools/vault.py list
    python tools/vault.py brief
    python tools/vault.py list --from 07.09.2026 --to 13.09.2026
    python tools/vault.py add --subject "Курсовая: глава 2" --date 10.09.2026 --pair 3 --type Учёба --priority p1
    python tools/vault.py edit --id 5019e955 --pair 4
    python tools/vault.py rm --id 5019e955
"""

import argparse
import base64
import datetime
import getpass
import json
import os
import re
import secrets
import sys
import uuid

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DATA_FILE = "my-data.json"
INDEX_FILE = "index.json"
# Локальный слой: выдуманные записи для проверки вёрстки. Лежат отдельно и
# закрыты .gitignore, поэтому в прод попасть не могут.
LOCAL_DATA_FILE = "my-data.local.json"
LOCAL_INDEX_FILE = "index.local.json"

ITERATIONS = 150_000     # столько же выводит ключ сайт
SLOT = 512               # длина одного блока после набивки: снаружи все фрагменты равны
CHUNK = SLOT - 2         # полезных байт в одном блоке (первые 2 байта — длина куска)
BATCH = 16               # число фрагментов округляется вверх до кратного

DATE_RE = re.compile(r"^\d{2}\.\d{2}\.\d{4}$")

# Те же пары, что в расписании группы: номер ставит запись в строку сетки.
PAIRS = {
    "1": "8:30–10:00",
    "2": "10:10–11:40",
    "3": "12:30–14:00",
    "4": "14:10–15:40",
    "5": "15:50–17:20",
    "6": "17:30–19:00",
    "7": "19:10–20:40",
}

# Тема дела: она же цвет полоски/чипа и группировка в «Памятке».
# Личные темы + учебные категории для совместимости с расписанием группы.
TYPES = (
    "Учёба", "Работа", "Здоровье", "Финансы", "Личное", "Проекты",
    "Лекция", "Семинар", "Практика", "Своё",
)

# Горизонт — насколько точно дело привязано ко времени. Подробности в docs/model.md.
HORIZONS = ("time", "day", "week", "month", "season")
PLACED = ("me", "auto")

# Повторяющееся дело хранится одним фрагментом с правилом, а не полусотней
# одинаковых записей: перенести танцы на час позже — одна правка, а не пятьдесят.
WEEKDAYS = {"пн": 0, "вт": 1, "ср": 2, "чт": 3, "пт": 4, "сб": 5, "вс": 6}


# ---- пароль и ключ ----------------------------------------------------------

def root():
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def read_password(given):
    if given:
        return given
    if os.environ.get("SCHEDULE_PASSWORD"):
        return os.environ["SCHEDULE_PASSWORD"]
    env = os.path.join(root(), ".env")
    if os.path.exists(env):
        with open(env, encoding="utf-8") as f:
            for line in f:
                key, _, value = line.partition("=")
                if key.strip() == "SCHEDULE_PASSWORD":
                    return value.strip()
    return getpass.getpass("Пароль: ")


def derive_key(password, salt):
    kdf = PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=ITERATIONS)
    return kdf.derive(password.encode("utf-8"))


# ---- фрагменты --------------------------------------------------------------

def b64(raw):
    return base64.b64encode(raw).decode()


def unb64(text):
    return base64.b64decode(text)


def seal_chunk(key, raw):
    """Шифрует один кусок байтов блоком постоянной длины SLOT (512 байт)."""
    if len(raw) > CHUNK:
        raise SystemExit(f"внутренняя ошибка: кусок {len(raw)} байт > {CHUNK}")
    block = len(raw).to_bytes(2, "big") + raw + b"\0" * (CHUNK - len(raw))
    iv = secrets.token_bytes(12)
    return b64(iv + AESGCM(key).encrypt(iv, block, None))


def unseal_chunk(key, fragment):
    blob = unb64(fragment)
    block = AESGCM(key).decrypt(blob[:12], blob[12:], None)
    size = int.from_bytes(block[:2], "big")
    return block[2:2 + size]


def seal(key, value):
    """Шифрует короткую запись одним блоком (для совместимости и пустых слотов)."""
    raw = b"" if value is None else json.dumps(value, ensure_ascii=False,
                                               separators=(",", ":")).encode("utf-8")
    if len(raw) > CHUNK:
        raise SystemExit(f"запись длиннее {CHUNK} байт — используйте seal_record")
    return seal_chunk(key, raw)


def seal_record(key, value):
    """Шифрует запись любого размера в 1..N одинаковых 512-байтных блоков."""
    if value is None:
        return [seal_chunk(key, b"")]
    raw = json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if not raw:
        return [seal_chunk(key, b"")]
    return [seal_chunk(key, raw[pos:pos + CHUNK]) for pos in range(0, len(raw), CHUNK)]


def unseal(key, fragment):
    raw = unseal_chunk(key, fragment)
    return json.loads(raw) if raw else None


def unseal_record(key, items, idx):
    """Расшифровывает запись из одного слота (int) или склеивает список слотов ([int, ...])."""
    indices = idx if isinstance(idx, list) else [idx]
    raw = b"".join(unseal_chunk(key, items[i]) for i in indices)
    return json.loads(raw) if raw else None


def seal_index(key, entries):
    """Индекс шифруется одним куском — он маленький и читается первым."""
    raw = json.dumps(entries, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    iv = secrets.token_bytes(12)
    return b64(iv + AESGCM(key).encrypt(iv, raw, None))


def unseal_index(key, blob):
    raw = unb64(blob)
    return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], None))


# ---- файлы ------------------------------------------------------------------

def load(password, local=False):
    """Отдаёт (ключ, записи, соль)."""
    index_path = os.path.join(root(), LOCAL_INDEX_FILE if local else INDEX_FILE)
    data_path = os.path.join(root(), LOCAL_DATA_FILE if local else DATA_FILE)

    if not os.path.exists(index_path):
        # Локальный слой шифруется той же солью, что боевой: ключ один, и сайт
        # читает оба файла, а не выбирает между ними.
        main_index = os.path.join(root(), INDEX_FILE)
        if local and os.path.exists(main_index):
            with open(main_index, encoding="utf-8") as f:
                salt = unb64(json.load(f)["salt"])
        else:
            salt = secrets.token_bytes(16)
        return derive_key(password, salt), [], salt

    with open(index_path, encoding="utf-8") as f:
        index_file = json.load(f)
    salt = unb64(index_file["salt"])
    key = derive_key(password, salt)
    try:
        entries = unseal_index(key, index_file["index"])
    except Exception:
        raise SystemExit("индекс этим паролем не открывается")

    with open(data_path, encoding="utf-8") as f:
        items = json.load(f)["items"]

    records = []
    for entry in entries:
        try:
            record = unseal_record(key, items, entry["i"])
        except Exception:
            raise SystemExit(f"фрагмент {entry['i']} не читается — индекс разошёлся с данными")
        if record is not None:
            records.append(record)
    return key, records, salt


def save(key, salt, records, local=False):
    """Пишет оба файла разом: одинаковые 512-байтные фрагменты и индекс к ним.

    Короткая запись (<=510 байт) лежит в одном слоте (i: int), длинная
    режется на несколько 512-байтных слотов (i: [i0, i1, ...]) и склеивается
    при чтении. Снаружи все элементы my-data.json остаются ровно по 512 байт.
    """
    ordered = sorted(records, key=sort_key)
    items = []
    entries = []
    for r in ordered:
        chunks = seal_record(key, r)
        start = len(items)
        items.extend(chunks)
        idx = start if len(chunks) == 1 else list(range(start, start + len(chunks)))
        entries.append({
            "d": r.get("date") or (r.get("period", "").split("-")[0] if r.get("period") else ""),
            "p": r.get("pair") or r.get("time", ""),
            "h": "repeat" if r.get("repeat") else r.get("horizon", "time"),
            "i": idx,
        })
    while len(items) % BATCH or not items:
        items.append(seal_chunk(key, b""))

    write_json(LOCAL_DATA_FILE if local else DATA_FILE, {"v": 1, "items": items})
    write_json(LOCAL_INDEX_FILE if local else INDEX_FILE,
               {"v": 1, "salt": b64(salt), "index": seal_index(key, entries)})


def write_json(name, value):
    with open(os.path.join(root(), name), "w", encoding="utf-8", newline="\n") as f:
        json.dump(value, f, ensure_ascii=False, indent=2)
        f.write("\n")


# ---- записи -----------------------------------------------------------------

def sort_key(record, blank="9"):
    """Ключ порядка. blank — чем заполнять пустую пару: у нижней границы
    диапазона это «раньше всех», у верхней — «позже всех».

    У дел без даты её роль играет начало периода, а у бессрочных — пустота:
    они уходят в конец, но из файла не пропадают."""
    date = record.get("date") or (record.get("period", "").split("-")[0] if record.get("period") else "")
    day, month, year = (date.split(".") + ["", "", ""])[:3]
    time = record.get("time", "")
    hh, _, mm = time.partition(":")
    return (year, month, day, record.get("pair") or blank, hh.zfill(2) if hh else "", mm)


def ruk(text):
    """ДД.ММ.ГГГГ -> ГГГГММДД: такие строки сравниваются как даты."""
    parts = (text or "").split(".")
    return parts[2] + parts[1] + parts[0] if len(parts) == 3 else ""


def parse_ru_date(text):
    if not text or not DATE_RE.match(text):
        return None
    d, m, y = (int(x) for x in text.split("."))
    return datetime.date(y, m, d)


def fmt_ru(d):
    return d.strftime("%d.%m.%Y")


def parse_repeat(args):
    """«вт,чт» плюс дата окончания — в правило повторения."""
    if not args.repeat:
        return None
    days = []
    for part in args.repeat.split(","):
        key = part.strip().lower()[:2]
        if key not in WEEKDAYS:
            raise SystemExit(f"день недели один из: {', '.join(WEEKDAYS)}")
        days.append(WEEKDAYS[key])
    if not args.until:
        raise SystemExit("к --repeat нужен --until: до какой даты повторять")
    if args.parity not in (None, "odd", "even", "any"):
        raise SystemExit("чётность одна из: odd, even, any")
    if not DATE_RE.match(args.until):
        raise SystemExit("дата окончания в формате ДД.ММ.ГГГГ")
    return {"days": sorted(set(days)), "until": args.until, "parity": args.parity or "any"}


def parse_moves(pairs):
    """«15.09.2026=22.09.2026» — перенос одного повторения на другую дату."""
    out = {}
    for item in pairs or []:
        src, _, dst = item.partition("=")
        if not DATE_RE.match(src.strip()) or not DATE_RE.match(dst.strip()):
            raise SystemExit("перенос задаётся как ДД.ММ.ГГГГ=ДД.ММ.ГГГГ")
        out[src.strip()] = dst.strip()
    return out


def parse_done_on(args):
    """Даты повторений, отмеченных сделанными — тот же формат, что у переноса."""
    for d in args.done_on or []:
        if not DATE_RE.match(d):
            raise SystemExit("--done-on в формате ДД.ММ.ГГГГ, как перенос")
    return list(args.done_on or [])


def guess_horizon(args, prev):
    """Горизонт из того, что задано: время -> день -> период -> без срока."""
    if args.horizon:
        return args.horizon
    if prev.get("horizon"):
        return prev["horizon"]
    if args.period:
        return "month" if args.horizon == "month" else "week"
    if args.time or args.pair:
        return "time"
    if args.date:
        return "day"
    return "season"


def parse_ttl(ttl, base_ru):
    """«14d» / «2w» / «3m» от даты создания -> ДД.ММ.ГГГГ."""
    if not ttl:
        return ""
    m = re.match(r"^(\d+)\s*([dwmднм])$", ttl.strip().lower())
    if not m:
        raise SystemExit("формат --ttl: число и единица, например 14d, 2w, 3m")
    n, unit = int(m.group(1)), m.group(2)
    days = n * (7 if unit in ("w", "н") else 30 if unit in ("m", "м") else 1)
    if base_ru and DATE_RE.match(base_ru):
        d, mo, y = (int(x) for x in base_ru.split("."))
        base = datetime.date(y, mo, d)
    else:
        base = datetime.date.today()
    return (base + datetime.timedelta(days=days)).strftime("%d.%m.%Y")


def parse_priority(val):
    """«0..3» или «p0..p3» -> int 0..3; пустая строка снимает приоритет."""
    s = str(val).strip().lower()
    if not s:
        return None
    if s.startswith("p"):
        s = s[1:]
    if s not in ("0", "1", "2", "3"):
        raise SystemExit("приоритет --priority: 0..3 (или p0..p3), пустая строка — снять")
    return int(s)


def resolve_done(args, record):
    """done — единый механизм завершения что для разового дела, что для
    повторяющегося: список дат. У разового в нём не больше одной — своей же
    даты; у повторяющегося — по одной на каждое отмеченное --done-on
    повторение. Тег для этого не годится: одна опечатка или правка тегов
    целиком тихо стирает отметку, а поле проверяется утилитой."""
    done = list(record.get("done") or [])
    if record["repeat"]:
        if args.done is not None:
            raise SystemExit("у повторяющегося дела done ставится на дату через --done-on, а не --done")
        return sorted(set(done + parse_done_on(args)))
    if args.done_on:
        raise SystemExit("--done-on только для повторяющегося дела — у разового своя дата: --done yes|no")
    if args.done == "yes":
        if not record["date"]:
            raise SystemExit("--done нужна дата — у дела без date (week/month/season) отмечать пока нечем")
        return [record["date"]]
    if args.done == "no":
        return []
    return done


def build(args, prev=None):
    """Дело: одно и то же для цели, задачи и пункта расписания — см. docs/model.md."""
    is_new = prev is None
    prev = prev or {}
    created = args.created if args.created is not None else prev.get("created", "")
    if not created and is_new:
        created = datetime.date.today().strftime("%d.%m.%Y")
    if created and not DATE_RE.match(created):
        raise SystemExit("дата создания (--created) в формате ДД.ММ.ГГГГ")
    expires = args.expires if args.expires is not None else prev.get("expires", "")
    if getattr(args, "ttl", None):
        expires = parse_ttl(args.ttl, created)
    if expires and not DATE_RE.match(expires):
        raise SystemExit("срок актуальности (--expires) в формате ДД.ММ.ГГГГ")
    pinned = bool(prev.get("pinned", False))
    if getattr(args, "pin", False):
        pinned = True
    if getattr(args, "unpin", False):
        pinned = False
    priority = prev.get("priority")
    if getattr(args, "priority", None) is not None:
        priority = parse_priority(args.priority)
    record = {
        "id": prev.get("id") or str(uuid.uuid4()),
        "horizon": guess_horizon(args, prev),
        "placed": args.placed or prev.get("placed", "me"),
        "parent": args.parent if args.parent is not None else prev.get("parent", ""),
        "period": args.period if args.period is not None else prev.get("period", ""),
        "date": args.date if args.date is not None else prev.get("date", ""),
        "pair": str(args.pair) if args.pair is not None else prev.get("pair", ""),
        "time": args.time if args.time is not None else prev.get("time", ""),
        "duration": int(args.duration) if args.duration else prev.get("duration"),
        "subject": args.subject if args.subject is not None else prev.get("subject", ""),
        "type": args.type if args.type is not None else prev.get("type", "Своё"),
        "teacher": args.teacher if args.teacher is not None else prev.get("teacher", ""),
        "room": args.room if args.room is not None else prev.get("room", ""),
        "note": args.note if args.note is not None else prev.get("note", ""),
        # Пустая строка — это --tag "": явно стереть все метки, а не оставить
        # прежние. Без этого стереть их было бы нечем.
        "tags": [t for t in args.tag if t] if args.tag else prev.get("tags", []),
        "repeat": parse_repeat(args) or prev.get("repeat"),
        "skip": sorted(set((prev.get("skip") or []) + list(args.skip or []))),
        "move": {**(prev.get("move") or {}), **parse_moves(args.move)},
        "done": list(prev.get("done") or []),
    }
    record["done"] = resolve_done(args, record)
    if created:
        record["created"] = created
    if expires:
        record["expires"] = expires
    if pinned:
        record["pinned"] = True
    if priority is not None:
        record["priority"] = priority
    why = args.why if getattr(args, "why", None) is not None else prev.get("why", "")
    if why:
        record["why"] = why
    short = args.short if getattr(args, "short", None) is not None else prev.get("short", "")
    if short:
        record["short"] = short.strip()
    # Обязательное зависит только от горизонта — в этом весь смысл модели.
    if not record["subject"]:
        raise SystemExit("обязателен --subject")
    horizon = record["horizon"]
    if horizon not in HORIZONS:
        raise SystemExit(f"горизонт один из: {', '.join(HORIZONS)}")
    if record["placed"] not in PLACED:
        raise SystemExit(f"placed один из: {', '.join(PLACED)}")
    if horizon in ("time", "day"):
        if not record["date"]:
            raise SystemExit(f"при горизонте {horizon} нужна --date")
        if not DATE_RE.match(record["date"]):
            raise SystemExit("дата в формате ДД.ММ.ГГГГ, как в расписании группы")
        if record["repeat"] and ruk(record["repeat"]["until"]) < ruk(record["date"]):
            raise SystemExit("дата окончания повторов раньше первой даты")
    if horizon == "time" and not record["pair"] and not record["time"]:
        raise SystemExit("при горизонте time нужен --pair или --time")
    if horizon in ("week", "month") and not record["period"]:
        raise SystemExit(f"при горизонте {horizon} нужен --period, например 07.09.2026-13.09.2026")
    if record["pair"] and record["pair"] not in PAIRS:
        raise SystemExit(f"номер пары один из: {', '.join(PAIRS)}")
    if record["type"] not in TYPES:
        raise SystemExit(f"тип один из: {', '.join(TYPES)}")
    return record


def show(records):
    if not records:
        print("пусто")
        return
    for record in records:
        horizon = record.get("horizon", "time")
        pair = record.get("pair")
        if horizon in ("week", "month"):
            when = f"{'неделя' if horizon == 'week' else 'месяц'} {record.get('period', '')}"
        elif horizon == "season":
            parts = []
            if record.get("created"):
                parts.append(f"с {record['created']}")
            if record.get("expires"):
                parts.append(f"до {record['expires']}")
            when = " ".join(parts) if parts else "без срока"
        elif horizon == "day":
            when = "в течение дня"
        else:
            when = f"{pair} пара {PAIRS[pair]}" if pair in PAIRS else (record.get("time") or "--:--")
            if not pair and record.get("duration"):
                when += f" +{record['duration']}м"
        who = f"  {record['teacher']}" if record.get("teacher") else ""
        where = f"  ауд. {record['room']}" if record.get("room") else ""
        rep = record.get("repeat")
        if rep:
            names = [k for k, v in sorted(WEEKDAYS.items(), key=lambda kv: kv[1]) if v in rep["days"]]
            parity = {"odd": " по нечётным", "even": " по чётным"}.get(rep.get("parity"), "")
            when += f"  ↻ {','.join(names)}{parity} до {rep['until']}"
            if record.get("skip"):
                when += f", кроме {', '.join(record['skip'])}"
            if record.get("move"):
                when += ", перенос " + ", ".join(f"{a}→{b}" for a, b in record["move"].items())
            if record.get("done"):
                when += f", сделано {', '.join(record['done'])}"
        marks = []
        if not rep and record.get("date") and record["date"] in (record.get("done") or []):
            marks.append("✓")
        if record.get("pinned"):
            marks.append("📌")
        if record.get("priority") is not None:
            marks.append(f"P{record['priority']}")
        prefix = (" ".join(marks) + " ") if marks else ""
        auto = " ~" if record.get("placed") == "auto" else "  "
        print(f"{record.get('date') or '..........'}{auto}{when}  {prefix}{record['subject']}"
              f"  [{record.get('type', '')}]{who}{where}  ({record['id'][:8]})")
        if record.get("tags"):
            print("      " + " ".join("#" + t for t in record["tags"]))
        if record.get("why"):
            print(f"      [зачем: {record['why']}]")
        if record.get("note"):
            print(f"      {record['note']}")


# Поля записи со значениями по умолчанию: import отдаёт их в build() тем же
# набором, что и разбор командной строки, поэтому расходиться им негде.
BLANK = {
    "subject": None, "short": None, "date": None, "pair": None, "time": None, "duration": None,
    "type": None, "teacher": None, "room": None, "note": None, "why": None,
    "tag": None, "done": None, "done_on": None, "horizon": None, "period": None,
    "placed": None, "parent": None, "repeat": None, "until": None, "parity": None,
    "skip": None, "move": None, "created": None, "expires": None, "ttl": None,
    "pin": False, "unpin": False, "priority": None,
}


def applies_on(record, date):
    """Стоит ли дело в этот день: своей датой или правилом повторения."""
    if record.get("date") == date:
        return True
    rule = record.get("repeat")
    if not rule:
        return False
    if date in (record.get("skip") or []):
        return False
    start, stop = ruk(record.get("date")), ruk(rule.get("until"))
    here = ruk(date)
    if not (start and stop and here) or not (start <= here <= stop):
        return False
    dt = parse_ru_date(date)
    return bool(dt and dt.weekday() in rule["days"])


def record_expiry(record):
    if record.get("expires"):
        return parse_ru_date(record["expires"])
    if record.get("period"):
        parts = record["period"].split("-")
        return parse_ru_date(parts[-1])
    return None


def record_created(record):
    if record.get("created"):
        return parse_ru_date(record["created"])
    if record.get("period"):
        return parse_ru_date(record["period"].split("-")[0])
    return None


def record_time_str(record):
    pair = record.get("pair")
    if pair in PAIRS:
        return PAIRS[pair]
    return record.get("time") or ""


def format_brief_line(record, date_str="", extra=""):
    marks = []
    if record.get("pinned"):
        marks.append("📌")
    if record.get("priority") is not None:
        marks.append(f"P{record['priority']}")
    t_val = record_time_str(record)
    t = f" {t_val}" if t_val else ""
    prefix = (" ".join(marks) + " ") if marks else ""
    tags = (" " + " ".join("#" + x for x in record.get("tags") or [])) if record.get("tags") else ""
    tail = f"  — {extra}" if extra else ""
    why = f"  [зачем: {record['why']}]" if record.get("why") else ""
    when = f"{date_str}{t}" if date_str else "памятка"
    return f"  {when}  {prefix}{record['subject']} [{record.get('type', '')}]{tags} ({record['id'][:8]}){tail}{why}"


def run_brief(records, today, back_days, ahead_days, anchor_days, ttl_warn_days):
    """Обзор на 360°: назад (незакрыто/закрыто), вперёд (ближайшее + P0/P1 якоря) и памятки с TTL."""
    back_start = today - datetime.timedelta(days=back_days)
    ahead_end = today + datetime.timedelta(days=ahead_days)
    anchor_end = today + datetime.timedelta(days=anchor_days)
    stale_cutoff = today - datetime.timedelta(days=60)

    missed_oneoff = []
    missed_repeats = []
    done_recent = []
    upcoming = []
    far_anchors = []

    for r in records:
        h = r.get("horizon", "time")
        if h not in ("time", "day"):
            continue
        done_set = set(r.get("done") or [])
        if r.get("repeat"):
            start = parse_ru_date(r.get("date"))
            stop = parse_ru_date(r["repeat"].get("until"))
            if not start or not stop:
                continue
            skip = set(r.get("skip") or [])
            moves = r.get("move") or {}
            past_total = past_done = 0
            last_missed = ""
            d = max(start, back_start)
            while d < today and d <= stop:
                ru = fmt_ru(d)
                if d.weekday() in r["repeat"]["days"] and ru not in skip:
                    eff = moves.get(ru, ru)
                    past_total += 1
                    if ru in done_set or eff in done_set:
                        past_done += 1
                    else:
                        last_missed = eff
                d += datetime.timedelta(days=1)
            if past_total and past_done < past_total:
                missed_repeats.append((r, past_done, past_total, last_missed))
            elif past_total and past_done == past_total:
                done_recent.append((fmt_ru(min(today - datetime.timedelta(days=1), stop)), r, f"повтор {past_done}/{past_total}"))

            d = max(start, today)
            end = min(stop, ahead_end)
            while d <= end:
                ru = fmt_ru(d)
                if d.weekday() in r["repeat"]["days"] and ru not in skip:
                    eff = moves.get(ru, ru)
                    eff_d = parse_ru_date(eff)
                    if eff_d and today <= eff_d <= ahead_end:
                        upcoming.append((eff_d, r, ru in done_set or eff in done_set))
                d += datetime.timedelta(days=1)
        else:
            dt = parse_ru_date(r.get("date"))
            if not dt:
                continue
            ru = r["date"]
            is_done = ru in done_set
            if back_start <= dt < today:
                if is_done:
                    done_recent.append((ru, r, ""))
                else:
                    missed_oneoff.append((dt, r))
            elif today <= dt <= ahead_end:
                if dt == today and is_done:
                    done_recent.append((ru, r, "сегодня"))
                upcoming.append((dt, r, is_done))
            elif ahead_end < dt <= anchor_end:
                pri = r.get("priority")
                if r.get("pinned") or (isinstance(pri, int) and pri <= 1):
                    far_anchors.append((dt, r))

    # Памятки (season / week / month) без привязки к дню: проверяем TTL и свежесть.
    memos_warn = []
    memos_active = []
    memos_expired_recent = []
    for r in records:
        if r.get("horizon", "time") in ("time", "day"):
            continue
        exp = record_expiry(r)
        cre = record_created(r)
        if exp:
            delta = (exp - today).days
            if delta < 0:
                if -back_days <= delta:
                    memos_expired_recent.append((delta, r))
            elif delta <= ttl_warn_days:
                memos_warn.append((delta, r))
            else:
                memos_active.append((delta, r))
        else:
            # Бессрочные: показываем закреплённые, с приоритетом или свежие (<=60 дней).
            if r.get("pinned") or r.get("priority") is not None or not cre or cre >= stale_cutoff:
                memos_active.append((9999, r))

    print(f"=== СВОДКА КАЛЕНДАРЯ на {fmt_ru(today)} (назад {back_days}д · вперёд {ahead_days}д · якоря {anchor_days}д) ===")

    print(f"\n[1] НАЗАД — НЕЗАКРЫТОЕ ({len(missed_oneoff)} разовых, {len(missed_repeats)} повторов):")
    if not missed_oneoff and not missed_repeats:
        print("  нет хвостов")
    for dt, r in sorted(missed_oneoff, key=lambda x: x[0]):
        ago = (today - dt).days
        print(format_brief_line(r, fmt_ru(dt), f"просрочено {ago}д — уточнить статус"))
    for r, done_n, tot_n, last_m in missed_repeats:
        print(format_brief_line(r, f"повтор {done_n}/{tot_n}", f"не отмечено, посл. {last_m}"))

    print(f"\n[2] НАЗАД — ЗАКРЫТОЕ ({len(done_recent)}):")
    if not done_recent:
        print("  пусто")
    for ru, r, extra in done_recent[-10:]:
        print("  ✓" + format_brief_line(r, ru, extra)[1:])

    print(f"\n[3] СЕГОДНЯ И БЛИЖАЙШИЕ {ahead_days} ДНЕЙ ({len(upcoming)}):")
    if not upcoming:
        print("  пусто")
    for dt, r, is_done in sorted(
        upcoming,
        key=lambda x: (
            x[0],
            record_time_str(x[1]) or "99:99",
            0 if x[1].get("pinned") else 1,
            x[1].get("priority") if isinstance(x[1].get("priority"), int) else 99,
        ),
    ):
        mark = "✓" if is_done else "·"
        print(f"  {mark}" + format_brief_line(r, fmt_ru(dt))[1:])

    print(f"\n[4] ДАЛЬНИЕ ЯКОРЯ P0/P1/📌 (+{ahead_days + 1}..+{anchor_days}д, {len(far_anchors)}):")
    if not far_anchors:
        print("  нет")
    for dt, r in sorted(far_anchors, key=lambda x: x[0]):
        left = (dt - today).days
        print(format_brief_line(r, fmt_ru(dt), f"через {left}д"))

    print(f"\n[5] ПАМЯТКИ И TTL (горящие/истёкшие: {len(memos_warn) + len(memos_expired_recent)}, активные: {len(memos_active)}):")
    for delta, r in sorted(memos_expired_recent, key=lambda x: x[0]):
        print(format_brief_line(r, f"до {fmt_ru(record_expiry(r))}", f"ИСТЕКЛА {-delta}д назад — закрыть или продлить!"))
    for delta, r in sorted(memos_warn, key=lambda x: x[0]):
        print(format_brief_line(r, f"до {fmt_ru(record_expiry(r))}", f"СКОРО ИСТЕКАЕТ: осталось {delta}д"))
    for delta, r in sorted(
        memos_active,
        key=lambda x: (
            0 if x[1].get("pinned") else 1,
            x[1].get("priority") if isinstance(x[1].get("priority"), int) else 99,
            x[0],
        ),
    ):
        exp = record_expiry(r)
        info = f"осталось {delta}д (до {fmt_ru(exp)})" if exp else "бессрочно"
        print(format_brief_line(r, "", info))
    if not (memos_expired_recent or memos_warn or memos_active):
        print("  нет активных памяток")


def find(records, ident):
    hits = [r for r in records if r["id"] == ident or r["id"].startswith(ident)]
    if not hits:
        raise SystemExit(f"запись {ident} не найдена")
    if len(hits) > 1:
        raise SystemExit(f"под {ident} подходит несколько записей — уточните id")
    return hits[0]


# ---- команды ----------------------------------------------------------------

def main():
    # Консоль Windows не в utf-8, и расшифрованное вышло бы кракозябрами.
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(description="Личное расписание: записи и индекс")
    sub = parser.add_subparsers(dest="cmd", required=True)

    def fields(p):
        p.add_argument("--subject", help="что за занятие или дело")
        p.add_argument("--short", help="1–2 главных слова для чипов Недели и Месяца (иначе выберется автоматически)")
        p.add_argument("--date", help="ДД.ММ.ГГГГ, как в расписании группы")
        p.add_argument("--pair", choices=tuple(PAIRS), help="номер пары: встанет в сетку недели")
        p.add_argument("--time", help="ЧЧ:ММ, если это не пара")
        p.add_argument("--duration", help="сколько минут займёт — нужно, чтобы видеть наложения")
        p.add_argument("--type", choices=TYPES, help="тема или тип: " + ", ".join(TYPES))
        p.add_argument("--teacher")
        p.add_argument("--room")
        p.add_argument("--note")
        p.add_argument("--why", help="зачем / цена вопроса (короткая рационализация для напоминаний)")
        p.add_argument("--tag", action="append",
                       help="метка по смыслу: спорт, здоровье, подработка. Можно несколько")
        p.add_argument("--done", choices=("yes", "no"), help="сделано (для разового дела)")
        p.add_argument("--horizon", choices=HORIZONS,
                       help="точность: time, day, week, month, season. Обычно понятен сам")
        p.add_argument("--period", help="границы для week и month: ДД.ММ.ГГГГ-ДД.ММ.ГГГГ")
        p.add_argument("--placed", choices=PLACED,
                       help="me — время выбрано владельцем, auto — предложено ассистентом")
        p.add_argument("--parent", help="id дела, из которого это выросло")
        p.add_argument("--repeat", help="дни недели через запятую: вт,чт")
        p.add_argument("--until", help="до какой даты повторять, ДД.ММ.ГГГГ")
        p.add_argument("--parity", choices=("odd", "even", "any"),
                       help="только нечётные или только чётные недели — чтобы недели не были одинаковыми")
        p.add_argument("--skip", action="append", help="отменить одно повторение: ДД.ММ.ГГГГ")
        p.add_argument("--move", action="append",
                       help="перенести одно повторение: ДД.ММ.ГГГГ=ДД.ММ.ГГГГ")
        p.add_argument("--done-on", action="append",
                       help="отметить сделанным одно повторение: ДД.ММ.ГГГГ")
        p.add_argument("--created", help="дата создания, ДД.ММ.ГГГГ (по умолчанию сегодня)")
        p.add_argument("--expires", help="срок актуальности памятки, ДД.ММ.ГГГГ (пустая строка — снять)")
        p.add_argument("--ttl", help="срок жизни от создания: например 14d, 2w, 3m")
        p.add_argument("--pin", action="store_true", help="закрепить наверху")
        p.add_argument("--unpin", action="store_true", help="открепить")
        p.add_argument("--priority", help="приоритет 0..3 (или p0..p3; пустая строка — снять)")

    for name, help_text in (
        ("list", "показать записи"),
        ("brief", "сводка 360°: хвосты, закрытое, ближайшее, якоря и TTL памяток"),
        ("add", "добавить"),
        ("edit", "изменить"),
        ("done", "отметить сделанным на дату"),
        ("undone", "снять отметку на дату"),
        ("rm", "удалить"),
        ("replan", "убрать всё, что расставлено автоматически"),
        ("import", "залить записи из json-файла"),
    ):
        p = sub.add_parser(name, help=help_text)
        p.add_argument("--password", help="иначе SCHEDULE_PASSWORD, .env или спросим")
        p.add_argument("--local", action="store_true",
                       help="локальный слой: видно только на своей машине, в git не уедет")
        if name in ("list", "replan"):
            p.add_argument("--from", dest="date_from", help="с этой даты")
            p.add_argument("--to", dest="date_to", help="по эту дату")
        if name == "list":
            p.add_argument("--filter-tag", dest="filter_tag", help="только записи с этой меткой")
        if name == "brief":
            p.add_argument("--today", help="опорная дата ДД.ММ.ГГГГ (по умолчанию сегодня)")
            p.add_argument("--back", type=int, default=14, help="сколько дней назад смотреть хвосты (по умолчанию 14)")
            p.add_argument("--ahead", type=int, default=7, help="ближайшие дни подробно (по умолчанию 7)")
            p.add_argument("--anchors", type=int, default=35, help="горизонт дальних P0/P1/📌 якорей (по умолчанию 35)")
            p.add_argument("--ttl-warn", type=int, default=14, help="порог предупреждения по TTL памяток в днях (по умолчанию 14)")
        if name in ("edit", "rm"):
            p.add_argument("--id", required=True)
        if name in ("done", "undone"):
            p.add_argument("--date", required=True, help="какой день, ДД.ММ.ГГГГ")
            p.add_argument("--id", help="одно дело; без него — все дела со временем на этот день")
        if name == "import":
            p.add_argument("--file", required=True,
                           help="json-список записей теми же полями, что у add")
            p.add_argument("--replace", action="store_true",
                           help="заменить всё, что было, а не дописать")
        if name in ("add", "edit"):
            fields(p)

    args = parser.parse_args()
    key, records, salt = load(read_password(args.password), args.local)

    if args.cmd == "brief":
        today = parse_ru_date(args.today) if args.today else datetime.date.today()
        if not today:
            raise SystemExit("дата --today в формате ДД.ММ.ГГГГ")
        run_brief(records, today, args.back, args.ahead, args.anchors, args.ttl_warn)
        return

    if args.cmd == "list":
        chosen = records
        # Границы сравниваем по дате, а не по полному ключу: иначе запись без
        # номера пары оказывается «позже» верхней границы того же дня.
        def day_key(text):
            day, month, year = (text.split(".") + ["", "", ""])[:3]
            return (year, month, day)

        if args.date_from:
            chosen = [r for r in chosen if day_key(r.get("date", "")) >= day_key(args.date_from)]
        if args.date_to:
            chosen = [r for r in chosen if day_key(r.get("date", "")) <= day_key(args.date_to)]
        if getattr(args, "filter_tag", None):
            chosen = [r for r in chosen if args.filter_tag in (r.get("tags") or [])]
        show(chosen)
        return

    if args.cmd == "import":
        with open(args.file, encoding="utf-8") as f:
            raw = json.load(f)
        if not isinstance(raw, list):
            raise SystemExit("в файле ожидается список записей")
        fresh = [build(argparse.Namespace(**{**BLANK, **item})) for item in raw]
        save(key, salt, ([] if args.replace else records) + fresh, args.local)
        print(f"залито записей: {len(fresh)}"
              + ("" if args.replace else f", всего стало {len(records) + len(fresh)}"))
        return

    if args.cmd in ("done", "undone"):
        if not DATE_RE.match(args.date):
            raise SystemExit("дата в формате ДД.ММ.ГГГГ")
        chosen = [find(records, args.id)] if args.id else [
            r for r in records if r.get("horizon", "time") == "time" and applies_on(r, args.date)]
        if not chosen:
            raise SystemExit(f"на {args.date} дел не нашлось")
        for record in chosen:
            marks = set(record.get("done") or [])
            marks.add(args.date) if args.cmd == "done" else marks.discard(args.date)
            record["done"] = sorted(marks)
        save(key, salt, records, args.local)
        print(f"{'отмечено' if args.cmd == 'done' else 'снято'} на {args.date}: {len(chosen)}")
        return

    if args.cmd == "add":
        record = build(args)
        save(key, salt, records + [record], args.local)
        print(f"добавлена {record['id'][:8]} — {record['subject']}")
        return

    if args.cmd == "edit":
        prev = find(records, args.id)
        record = build(args, prev)
        records[records.index(prev)] = record
        save(key, salt, records, args.local)
        print(f"изменена {record['id'][:8]} — {record['subject']}")
        return

    if args.cmd == "replan":
        # Своё время владельца неприкосновенно: убираем только предложенное.
        def day_key(text):
            day, month, year = (text.split(".") + ["", "", ""])[:3]
            return (year, month, day)

        doomed = [r for r in records if r.get("placed") == "auto"]
        if args.date_from:
            doomed = [r for r in doomed if day_key(r.get("date", "")) >= day_key(args.date_from)]
        if args.date_to:
            doomed = [r for r in doomed if day_key(r.get("date", "")) <= day_key(args.date_to)]
        if not doomed:
            print("нечего пересобирать: автоматически расставленного нет")
            return
        left = [r for r in records if r not in doomed]
        save(key, salt, left, args.local)
        print(f"убрано автоматически расставленных: {len(doomed)}")
        for r in doomed:
            print(f"  {r.get('date') or '..........'}  {r['subject']}")
        return

    if args.cmd == "rm":
        record = find(records, args.id)
        records.remove(record)
        save(key, salt, records, args.local)
        print(f"удалена {record['id'][:8]} — {record['subject']}")
        return


if __name__ == "__main__":
    sys.exit(main())
