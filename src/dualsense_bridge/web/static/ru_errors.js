/* DualSense Bridge v0.6.4 — Russian Microcopy, Error/Reason Translator & Pluralizer (Strict CSP) */
"use strict";

(function () {
  function plRu(count, one, few, many) {
    const n = Math.abs(Math.trunc(Number(count) || 0));
    const mod100 = n % 100;
    const mod10 = n % 10;
    if (mod100 >= 11 && mod100 <= 19) return `${n} ${many}`;
    if (mod10 === 1) return `${n} ${one}`;
    if (mod10 >= 2 && mod10 <= 4) return `${n} ${few}`;
    return `${n} ${many}`;
  }

  const ERROR_CODE_RU = {
    CSRF_FAILED: "Сессия безопасности устарела — обновите страницу и повторите действие.",
    CSRF_INVALID: "Сессия безопасности устарела — обновите страницу и повторите действие.",
    ORIGIN_FORBIDDEN: "Запрос отклонён политикой безопасности источника (Origin).",
    HOST_FORBIDDEN: "Запрос отклонён: недопустимый заголовок Host (разрешён только localhost).",
    INVALID_JSON: "Сервер получил некорректные данные JSON.",
    DUPLICATE_JSON_KEY: "Отклонён запрос с дублирующимися полями JSON.",
    VALIDATION_ERROR: "Проверьте введённые параметры — часть значений вне допустимого диапазона.",
    PROFILE_BUILTIN_PROTECTED: "Встроенный профиль нельзя удалить — используйте «Сбросить» или «Клонировать».",
    PROFILE_EXISTS: "Профиль с таким ID уже существует. Выберите другое имя.",
    PROFILE_ALREADY_EXISTS: "Профиль с таким ID уже существует. Выберите другое имя.",
    PROFILE_NOT_FOUND: "Указанный профиль не найден.",
    GAME_NOT_FOUND: "Игра не обнаружена на диске — выполните сканирование или добавьте папку игры.",
    MOD_NOT_FOUND: "Указанный мод не найден в каталоге.",
    MOD_NOT_STAGED: "Сначала скачайте или загрузите .zip архив мода.",
    MOD_ALREADY_INSTALLED: "Этот мод уже установлен для выбранной игры.",
    MANUAL_INSTALL_REQUIRED: "Этот мод требует ручной загрузки архива с NexusMods или GitHub, после чего выберите его .zip-файл.",
    SCAN_DIR_PROTECTED: "Системные папки Windows и Program Files уже проверяются лаунчерами автоматически; выберите отдельную папку с играми (например, D:\\Games).",
    PROTECTED_PROGRAM_FILES: "Системные папки Windows и Program Files уже проверяются лаунчерами автоматически; выберите отдельную папку с играми (например, D:\\Games).",
    PROTECTED_PATH: "Защищённый системный путь недоступен для изменения — выберите папку с играми.",
    SCAN_DIR_NOT_FOUND: "Папка не найдена на диске. Проверьте путь или подключите внешний накопитель.",
    HARDWARE_CONNECTED: "Подключён реальный DualSense — режим Mock-симулятора недоступен при активном контроллере.",
    MOCK_MODE_CONFLICT: "Подключён реальный DualSense — действие Mock-симулятора недоступно при активном контроллере.",
    HARDWARE_REQUIRED: "Выбранный аппаратный аудиовыход (USB 4-ch) требует подключённый DualSense по USB-C и недоступен в демо-режиме Mock — подключите контроллер или выберите режим Auto/Mock.",
    SINK_UNAVAILABLE_IN_MOCK: "Выбранный аппаратный аудиовыход (USB 4-ch) недоступен в демо-режиме Mock — подключите DualSense по USB-C или выберите режим Mock/Auto.",
    MOCK_ONLY: "Действие доступно только в режиме Mock-симулятора.",
    UNSUPPORTED_ACTION: "Запрошенное действие не входит в безопасный список System Doctor.",
    UNKNOWN_STEAM_APP_ID: "Указанный Steam App ID не найден среди поддерживаемых игр.",
    BACKUP_CORRUPT: "Резервная копия файлов повреждена — проверьте целостность файлов игры в Steam или Epic.",
    PORT_FORBIDDEN: "Порт 3240 зарезервирован политикой безопасности (RuDesktop). Выберите другой порт.",
    RATE_LIMITED: "Слишком частые запросы — подождите секунду и повторите.",
    ZIP_INVALID: "Архив .zip повреждён или отклонён проверкой безопасности (Zip-Slip / symlink).",
    INVALID_ZIP: "Архив .zip повреждён или отклонён проверкой безопасности (Zip-Slip / symlink).",
    SHA256_MISMATCH: "Контрольная сумма SHA-256 файла не совпала — загрузка отклонена для безопасности.",
    UNSAFE_URL: "Ссылка не входит в доверенный список HTTPS (GitHub / NexusMods).",
    PAYLOAD_TOO_LARGE: "Размер файла или запроса превышает допустимый лимит безопасности (HTTP 413).",
    UNSUPPORTED_MEDIA_TYPE: "Неподдерживаемый формат данных запроса (HTTP 415).",
    BAD_REQUEST: "Некорректный запрос — проверьте введённые данные.",
    FORBIDDEN: "Доступ запрещён политикой безопасности локального сервера.",
    NOT_FOUND: "Запрошенный объект или маршрут не найден.",
    CONFLICT: "Конфликт состояния — обновите данные и повторите попытку.",
    INTERNAL_ERROR: "Внутренняя ошибка локального сервера. Проверьте журнал диагностики.",
    UPSTREAM_ERROR: "Внешний сервис (GitHub / NexusMods) вернул ошибку — повторите позже.",
    SERVICE_UNAVAILABLE: "Сервис временно недоступен — проверьте подключение и повторите.",
    UPSTREAM_TIMEOUT: "Истекло время ожидания ответа от GitHub / NexusMods.",
  };

  const REASON_RU = {
    no_controller: "Подключите DualSense, чтобы проверить отдачу в руках.",
    cooldown: "Подождите секунду перед повторным импульсом.",
    yield_active: "Сейчас контроллером управляет запущенная игра (авто-уступка).",
    manual_pause: "Мост поставлен на паузу вручную — снимите паузу для проверки.",
    dock_sleep: "DualSense находится на зарядной станции (режим сна).",
    r2_pulled: "Отпустите курок R2 — режим применится сразу после отпускания.",
    r2_pressed: "Отпустите курок R2 — настройка применится сразу после отпускания.",
    r2_deferred: "Курок R2 был нажат — новый режим применится автоматически, как только вы отпустите курок.",
    hid_rumble_fallback: "USB 4-ch аудио недоступно — отправлен безопасный виброимпульс по HID.",
    unavailable: "Функция сейчас недоступна в текущем режиме подключения.",
    native: "уступка игре с родным DualSense (USB)",
    native_usb: "уступка игре с родным DualSense (USB)",
    direct_hid_mod: "уступка прямому DualSense-моду (Direct-HID)",
    direct_hid_yield: "уступка прямому DualSense-моду (Direct-HID)",
    device_reconnecting: "переподключение контроллера",
    discarded_by_reset: "Обновление каталога отменено из-за сброса кэша — файлы не перезаписаны.",
    skipped_stale: "Встроенный каталог уже новее или актуален — обновление с GitHub не требуется.",
    rumble_fallback: "USB 4-ch аудио недоступно (Bluetooth/тишина) — отправлен безопасный виброимпульс.",
    usb_4ch_ready: "Отправлен полный тактильный импульс (курки + HD-вибрация).",
    stopped: "Тактильный полигон остановлен, курки возвращены в рабочий режим.",
  };

  const DONGLE_WARN_RU = {
    DONGLE_LOCK_VOLUME: "В DS5Dongle включена блокировка громкости (lock_volume) — отключите на веб-странице адаптера для чистой HD-вибрации.",
    DONGLE_TRIGGER_REDUCE: "В DS5Dongle включено ослабление триггеров (trigger_reduce > 0) — курки могут казаться мягче обычного.",
    DONGLE_FORCED_MIC: "DS5Dongle принудительно перенаправляет микрофон — проверьте настройки адаптера.",
    DONGLE_FORCED_SPEAKER: "DS5Dongle принудительно перенаправляет динамик — проверьте настройки адаптера.",
    DONGLE_WEAK_RSSI: "Слабый радиосигнал DS5Dongle (< -78 дБм) — перенесите адаптер ближе или используйте USB-удлинитель.",
    DONGLE_OUTDATED_FW: "Доступна более новая прошивка DS5Dongle v0.8.0 на GitHub.",
  };

  const CONFLICT_RU = {
    AUDIO_DEFAULT_HIJACK: {
      title: "Windows переключила звук на DualSense",
      summary: "Геймпад перехватил роль основного устройства вывода — верните колонки/наушники в параметрах звука Windows.",
      recommendation: "Откройте «Параметры звука» Windows и выберите ваши основные колонки или наушники по умолчанию.",
    },
    STEAM_INPUT_CONFLICT: {
      title: "Конфликт системы ввода Steam (Steam Input)",
      summary: "Steam Input перехватывает DualSense и отключает нативные адаптивные курки и HD-вибрацию.",
      recommendation: "Откройте свойства игры в Steam → Контроллер → выберите «Отключить систему ввода Steam».",
    },
    DUALSENSE_MIC_ZERO_VOLUME: {
      title: "Микрофон DualSense на 0% или отключён",
      summary: "В Windows уровень микрофона контроллера равен 0% или включён Mute.",
      recommendation: "Нажмите «Исправить микрофон» или поднимите уровень записи в параметрах звука Windows.",
    },
    USB_AFTER_BT_AUDIO_LOCKED: {
      title: "USB-аудио DualSense заблокировано после Bluetooth",
      summary: "После перехода с Bluetooth на кабель USB-C 4-канальное аудиоустройство DualSense не активировалось.",
      recommendation: "Отключите и заново подключите кабель USB-C или проверьте устройство Wireless Controller в звуке Windows.",
    },
    DUALSENSE_HAPTICS_ENDPOINT_HEALTH: {
      title: "Канал HD-вибрации DualSense приглушён в Windows",
      summary: "Громкость аудиоустройства Wireless Controller (DualSense) снижена или отключена (Mute), из-за чего HD-вибрация не ощущается.",
      recommendation: "Нажмите «Поднять громкость DualSense» или выставьте 100% на устройстве Wireless Controller в звуке Windows.",
    },
    HID_OPEN_BLOCKED: {
      title: "Доступ к DualSense занят другой программой",
      summary: "Другое приложение (например, DS4Windows, Steam или HidHide) удерживает монопольный доступ к контроллеру.",
      recommendation: "Закройте сторонние менеджеры геймпада, затем переподключите DualSense.",
    },
  };

  const PATTERN_RU = [
    [/csrf/i, ERROR_CODE_RU.CSRF_INVALID],
    [/builtin.*protect|cannot delete.*builtin/i, ERROR_CODE_RU.PROFILE_BUILTIN_PROTECTED],
    [/already exists|duplicate.*profile/i, ERROR_CODE_RU.PROFILE_ALREADY_EXISTS],
    [/already installed/i, ERROR_CODE_RU.MOD_ALREADY_INSTALLED],
    [/manual install/i, ERROR_CODE_RU.MANUAL_INSTALL_REQUIRED],
    [/program files|protected.*dir|protected.*path|system.*dir|appdata/i, ERROR_CODE_RU.PROTECTED_PROGRAM_FILES],
    [/port\s*3240|rudesktop/i, ERROR_CODE_RU.PORT_FORBIDDEN],
    [/sha-?256|checksum|digest/i, ERROR_CODE_RU.SHA256_MISMATCH],
    [/zip-?slip|symlink|invalid zip|bad zip/i, ERROR_CODE_RU.INVALID_ZIP],
    [/not staged|no staged/i, ERROR_CODE_RU.MOD_NOT_STAGED],
    [/unavailable in mock/i, ERROR_CODE_RU.HARDWARE_REQUIRED],
    [/only active in --mock|only available in mock|mock.*only/i, ERROR_CODE_RU.MOCK_ONLY],
    [/real hardware|hardware.*connected|mock transport/i, ERROR_CODE_RU.MOCK_MODE_CONFLICT],
    [/unsafe url|non-allowlisted|must target api\.github\.com/i, ERROR_CODE_RU.UNSAFE_URL],
    [/scan directory not found/i, ERROR_CODE_RU.SCAN_DIR_NOT_FOUND],
    [/game not found/i, ERROR_CODE_RU.GAME_NOT_FOUND],
    [/unsupported media/i, ERROR_CODE_RU.UNSUPPORTED_MEDIA_TYPE],
    [/too large|exceeds maximum/i, ERROR_CODE_RU.PAYLOAD_TOO_LARGE],
    [/steam_app_id/i, ERROR_CODE_RU.UNKNOWN_STEAM_APP_ID],
    [/failed to fetch|networkerror|load failed/i, "Нет связи с локальным сервером DS5SenseLink — проверьте, что программа запущена."],
    [/unexpected non-json|invalid json/i, "Сервер вернул неожиданный ответ. Обновите страницу."],
    [/rate.?limit|too many requests/i, ERROR_CODE_RU.RATE_LIMITED],
  ];

  const GRADE_RU = {
    insufficient_data: "Недостаточно данных (< 50 кадров)",
    excellent: "Отлично",
    good: "Хорошо",
    warn: "Есть замечания",
    degraded: "Требует внимания",
    fair: "Удовлетворительно",
    poor: "Требует внимания",
  };

  function hasCyrillic(str) {
    return /[А-Яа-яЁё]/.test(String(str || ""));
  }

  function translateReason(code, fallback = "") {
    const key = String(code || "").trim();
    if (!key) return fallback;
    if (REASON_RU[key]) return REASON_RU[key];
    const low = key.toLowerCase();
    if (REASON_RU[low]) return REASON_RU[low];
    if (DONGLE_WARN_RU[key]) return DONGLE_WARN_RU[key];
    if (hasCyrillic(key)) return key;
    return fallback || "Операция временно недоступна.";
  }

  function translateDongleWarning(code) {
    const key = String(code || "").trim();
    return DONGLE_WARN_RU[key] || (hasCyrillic(key) ? key : "Предупреждение адаптера DS5Dongle.");
  }

  const GENERIC_ERROR_CODES = new Set([
    "VALIDATION_ERROR", "BAD_REQUEST", "NOT_FOUND", "CONFLICT", "FORBIDDEN",
    "INTERNAL_ERROR", "UPSTREAM_ERROR", "SERVICE_UNAVAILABLE", "UPSTREAM_TIMEOUT",
  ]);

  function translateError(errOrMsg, errorCode = "") {
    const code = String(errorCode || (errOrMsg && errOrMsg.errorCode) || "").trim();
    if (code && ERROR_CODE_RU[code] && !GENERIC_ERROR_CODES.has(code)) return ERROR_CODE_RU[code];
    const raw = typeof errOrMsg === "string"
      ? errOrMsg.trim()
      : String((errOrMsg && errOrMsg.message) || errOrMsg || "").trim();
    if (!raw) {
      return (code && ERROR_CODE_RU[code]) || "Произошла неизвестная ошибка. Повторите попытку.";
    }
    if (ERROR_CODE_RU[raw]) return ERROR_CODE_RU[raw];
    if (REASON_RU[raw]) return REASON_RU[raw];
    if (hasCyrillic(raw)) return raw;
    for (let i = 0; i < PATTERN_RU.length; i += 1) {
      if (PATTERN_RU[i][0].test(raw)) return PATTERN_RU[i][1];
    }
    if (code && ERROR_CODE_RU[code]) return ERROR_CODE_RU[code];
    const httpMatch = raw.match(/^HTTP\s+(\d{3})\b/i);
    if (httpMatch) {
      const st = Number(httpMatch[1]);
      if (st === 400) return "Некорректный запрос (HTTP 400). Проверьте введённые данные.";
      if (st === 403) return ERROR_CODE_RU.CSRF_FAILED;
      if (st === 404) return "Запрошенный объект или маршрут не найден (HTTP 404).";
      if (st === 409) return "Конфликт состояния (HTTP 409). Обновите данные и попробуйте снова.";
      if (st >= 500) return `Внутренняя ошибка локального сервера (HTTP ${st}).`;
    }
    return `Ошибка выполнения запроса: ${raw.slice(0, 140)}`;
  }

  function translateConflict(item) {
    if (!item || typeof item !== "object") return { title: "Предупреждение", summary: "", recommendation: "" };
    const code = String(item.code || "").trim();
    const mapped = CONFLICT_RU[code] || null;
    const title = item.title && hasCyrillic(item.title) ? String(item.title) : ((mapped && mapped.title) || String(item.title || code || "Предупреждение"));
    const summary = item.summary && hasCyrillic(item.summary) ? String(item.summary) : ((mapped && mapped.summary) || String(item.summary || ""));
    const recommendation = item.recommendation && hasCyrillic(item.recommendation)
      ? String(item.recommendation)
      : ((mapped && mapped.recommendation) || String(item.recommendation || ""));
    return { ...item, title, summary, recommendation };
  }

  const BDM_VERDICT = {
    6: "✓ BDM-060 (CFI-ZCT2W, AK8CFIZCT2) — Рекомендуемая ревизия #1 (12–15 ч, DS5Dongle v0.8.0 OK)",
    5: "✓ BDM-050 (CFI-ZCT1W, AK8CFIZCT1B) — Отличный запасной вариант (8–12 ч)",
    4: "○ BDM-040 (CFI-ZCT1W, AK8CFIZCT1B) — Допустимо, усиленные триггеры (7–10 ч)",
    3: "○ BDM-030 (CFI-ZCT1W, AK8CFIZCT1A) — Допустимо, усиленные триггеры (7–10 ч)",
    2: "✕ BDM-020 (CFI-ZCT1W, AK8CFIZCT1A) — Избегать (слабые пружины, ранний дрифт)",
    1: "✕ BDM-010 (CFI-ZCT1W, AK8CFIZCT1) — Избегать (первая ревизия, слабые пружины, ранний дрифт)",
  };

  function decodeDualSenseSerial(raw) {
    const s = String(raw || "").trim().toUpperCase();
    if (!s) return "Введите модель или серийник";
    if (/\b(?:CFI-?)?ZCT2W?\b/.test(s) || /\bAK8-?CFIZCT2(?![A-Z0-9])/.test(s) || /\bBDM[- ]?060\b/.test(s)) return BDM_VERDICT[6];
    if (s.includes("ZCP1") || /\bEDGE\b/.test(s)) {
      return "⚠ DualSense Edge (CFI-ZCP1, AK8CFIZCP1) — 5–6 ч батарея, открытые баги DS5Dongle (#269/#285/#292)";
    }
    const bdmMatch = s.match(/\bBDM[- ]?0([1-5])0\b/);
    if (bdmMatch) return BDM_VERDICT[Number(bdmMatch[1])];
    if (/\bAK8-?CFIZCT1B(?![A-Z0-9])/.test(s)) return "✓ FCC AK8CFIZCT1B = BDM-040 / BDM-050 (CFI-ZCT1W) — уточните по 2-му символу серийника ('4' или '5')";
    if (/\bAK8-?CFIZCT1A(?![A-Z0-9])/.test(s)) return "○ FCC AK8CFIZCT1A = BDM-020 / BDM-030 (CFI-ZCT1W) — уточните по 2-му символу серийника ('2' — избегать, '3' — допустимо)";
    if (/\bAK8-?CFIZCT1(?![A-Z0-9])/.test(s)) return "✕ FCC AK8CFIZCT1 (без суффикса A/B) = BDM-010 (CFI-ZCT1W) — Избегать (ранняя ревизия)";
    if (/\b(?:CFI-?)?ZCT1W?\b/.test(s)) return "○ Модель CFI-ZCT1W (BDM-010..050) — введите FCC ID (AK8CFIZCT1/1A/1B) или серийный номер (2-й символ 1–5)";
    const compact = s.replace(/[-\s]+/g, "");
    if (compact.length >= 2 && /^[A-Z][1-6][A-Z0-9]*$/.test(compact)) return BDM_VERDICT[Number(compact[1])];
    return "Укажите модель (CFI-ZCT2W / BDM-050), FCC ID (AK8CFIZCT1B/2) или серийный номер (напр. G523…)";
  }

  function formatGrade(grade) {
    const g = String(grade || "").trim().toLowerCase();
    return GRADE_RU[g] || "Недостаточно данных";
  }

  function formatGradeBadge(grade) {
    const g = String(grade || "").trim().toLowerCase();
    const cls = g === "excellent" || g === "good"
      ? "badge-ok"
      : (g === "warn" || g === "fair"
        ? "badge-warn"
        : (g === "degraded" || g === "poor" ? "badge-error" : "badge-info"));
    return { text: formatGrade(g), cls };
  }

  const EASY_COUCH_CHORDS = [
    ["Mute + D-Pad ← / →", "Переключить один из 5 режимов (Авто / Шутер / Гонки / Сюжет / Эко)"],
    ["Mute + D-Pad ↑ / ↓", "Усилить или ослабить вибрацию"],
    ["Mute + Touchpad", "Включить или поставить на паузу вибрацию по звуку"],
    ["Mute + Options (1.5с)", "Аккуратно отключить геймпад по Bluetooth"],
    ["Edge Fn + D-Pad ← / →", "Быстрая смена режима (для DualSense Edge)"],
    ["D-Pad / Стик · ✕ · ○ · L1/R1", "Выбор кнопок в этом окне (только когда окно открыто на экране)"],
  ];
  const EASY_HELP_ITEMS = [
    ["Что такое «Авто-уступка игре» (Auto-Yield)?", "Когда у игры есть встроенная поддержка DualSense или установлен прямой мод, мост сам временно уступает ей геймпад, чтобы не было двойных нажатий и конфликтов. После выхода из игры мост автоматически возвращается к работе."],
    ["5 режимов и 2 ползунка", "«Авто» сам подстраивает ощущения под запущенную игру; «Шутер», «Гонки», «Сюжет» и «Эко» позволяют задать характер курков вручную. Ползунки меняют силу сопротивления и отдачи, а кнопка «⚡ Тест в руках» отправляет короткий безопасный импульс."],
    ["Кабель USB-C / DS5Dongle или Bluetooth?", "По кабелю USB-C или через адаптер DS5Dongle доступны HD-вибрация по звуку игры и родная поддержка DualSense в играх. По Bluetooth работают автопрофили и беспроводная вибрация."],
    ["Моды, иконки и «Вспомогательные загрузчики»", "Для одной игры часто есть два дополняющих мода — например, адаптивные курки + иконки PlayStation (✕ ○ □ △); их удобно ставить вместе. «Вспомогательные загрузчики» нужны только отдельным модам. Перед входом в онлайн (GTA Online, Red Dead Online) всегда нажимайте «Откатить» в 1 клик."],
    ["Когда нужен режим «🛠️ Pro»?", "Простой режим закрывает большинство задач автоматически. Переключайтесь в «🛠️ Pro», если хотите вручную рисовать графики курков, настраивать аудио-эквалайзер, гоночную телеметрию или глубокую диагностику ПК."],
  ];
  const PRO_TAB_TOOLTIPS = {
    "tab-btn-overview": "Состояние геймпада, живая схема кнопок, подсветка, заряд и правила авто-уступки играм",
    "tab-btn-triggers": "Ручная настройка сопротивления курков L2/R2 на графике, рисование кривых и запись",
    "tab-btn-audio": "Преобразование звука игры в HD-вибрацию DualSense, эквалайзер и фильтр микрофона",
    "tab-btn-telemetry": "Прямая телеметрия автосимуляторов (Forza, F1, Assetto Corsa, BeamNG): педали и тахометр",
    "tab-btn-profiles": "Каталог игр, привязка профилей к .exe и выбор авто-уступки для каждой игры",
    "tab-btn-mods": "Расширенный менеджер модов DualSense: скачивание, проверка SHA-256, установка и откат",
    "tab-btn-dsx": "Локальный мост для модов формата DSX (UDP 6969) и журнал входящих пакетов",
    "tab-btn-guide": "Советы по выбору кабеля USB-C, адаптера DS5Dongle и совместимости DualSense на ПК",
    "tab-btn-doctor": "Диагностика ПК, проверка конфликтов Steam и звука, тест дрейфа стиков",
  };

  const HEALTH_ADVICE_RU = [
    ["High RF/USB packet drop rate", "Замечены высокие потери пакетов RF/USB; перейдите на USB-C или расположите контроллер ближе к Bluetooth-адаптеру / DS5Dongle в прямой видимости."],
    ["Moderate packet drops detected", "Замечены умеренные потери пакетов; предпочтительнее USB-C или уменьшение помех 2.4 ГГц."],
    ["Elevated OS scheduling jitter", "Повышенный джиттер планировщика Windows; проверьте фоновую нагрузку CPU, схему электропитания и выборочное отключение USB."],
    ["Significant stick drift or snapback", "Замечен заметный дрейф или отскок (snapback) стика; при необходимости проверьте калибровку через внешний WebHID-инструмент во вкладке «Гайд покупки» (Health Lab работает строго только на чтение)."],
    ["Minor stick drift, circularity deviation", "Небольшой дрейф, отклонение круговой ошибки или отскок стика; можно чуть увеличить мёртвую зону в игре или проверить калибровку через WebHID во вкладке «Гайд покупки»."],
    ["Factory Feature 0x05 IMU calibration unavailable", "Заводская калибровка IMU (Feature 0x05) недоступна; активны безопасные стандартные коэффициенты гироскопа и акселерометра."],
    ["Insufficient telemetry samples", "Недостаточно телеметрии для точной оценки; подержите контроллер подключённым пару секунд."],
    ["Read-only Health Lab: zero NVS/EEPROM", "Режим только чтения (Read-Only): ни одной записи в память NVS/EEPROM контроллера не отправлялось."],
  ];

  function translateHealthAdvice(msg) {
    const raw = String(msg || "");
    for (let i = 0; i < HEALTH_ADVICE_RU.length; i += 1) {
      if (raw.startsWith(HEALTH_ADVICE_RU[i][0])) return HEALTH_ADVICE_RU[i][1];
    }
    return raw;
  }

  window.DSB_RU = {
    plRu,
    translateError,
    translateReason,
    translateDongleWarning,
    translateConflict,
    translateHealthAdvice,
    formatGrade,
    formatGradeBadge,
    decodeDualSenseSerial,
    EASY_COUCH_CHORDS,
    EASY_HELP_ITEMS,
    PRO_TAB_TOOLTIPS,
    ERROR_CODE_RU,
    REASON_RU,
    DONGLE_WARN_RU,
  };
})();
