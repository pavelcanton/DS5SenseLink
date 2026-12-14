/* DS5SenseLink v0.8.1 — RU/EN i18n Engine, Russian Microcopy, Error Translator & Formatters (Strict CSP) */
"use strict";

(function () {
  const LS_LANG_KEY = "dsb_lang";
  const VALID_LANGS = new Set(["ru", "en"]);
  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "CODE", "PRE", "NOSCRIPT"]);
  const SKIP_IDS = new Set(["dsb-lang-toggle", "app-version-chip", "wire-hex", "bt-tlv-hex", "health-passport-out", "dsx-events", "fw3-wt-log"]);

  function plRu(count, one, few, many) {
    const n = Math.abs(Math.trunc(Number(count) || 0));
    const mod100 = n % 100, mod10 = n % 10;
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
    AUDIO_DEFAULT_HIJACK: { title: "Windows переключила звук на DualSense", summary: "Геймпад перехватил роль основного устройства вывода — верните колонки/наушники в параметрах звука Windows.", recommendation: "Откройте «Параметры звука» Windows и выберите ваши основные колонки или наушники по умолчанию." },
    STEAM_INPUT_CONFLICT: { title: "Конфликт системы ввода Steam (Steam Input)", summary: "Steam Input перехватывает DualSense и отключает нативные адаптивные курки и HD-вибрацию.", recommendation: "Откройте свойства игры в Steam → Контроллер → выберите «Отключить систему ввода Steam»." },
    DUALSENSE_MIC_ZERO_VOLUME: { title: "Микрофон DualSense на 0% или отключён", summary: "В Windows уровень микрофона контроллера равен 0% или включён Mute.", recommendation: "Нажмите «Исправить микрофон» или поднимите уровень записи в параметрах звука Windows." },
    USB_AFTER_BT_AUDIO_LOCKED: { title: "USB-аудио DualSense заблокировано после Bluetooth", summary: "После перехода с Bluetooth на кабель USB-C 4-канальное аудиоустройство DualSense не активировалось.", recommendation: "Удерживайте кнопку PS 10 секунд до полного выключения геймпада, затем заново подключите кабель USB-C и проверьте устройство Wireless Controller в звуке Windows." },
    DUALSENSE_HAPTICS_ENDPOINT_HEALTH: { title: "Канал HD-вибрации DualSense приглушён в Windows", summary: "Громкость аудиоустройства Wireless Controller (DualSense) снижена или отключена (Mute), из-за чего HD-вибрация не ощущается.", recommendation: "Нажмите «Поднять громкость DualSense» или выставьте 100% на устройстве Wireless Controller в звуке Windows." },
    HID_OPEN_BLOCKED: { title: "Доступ к DualSense занят другой программой", summary: "Другое приложение (например, DS4Windows, DSX, reWASD, Steam или HidHide) удерживает монопольный доступ к контроллеру.", recommendation: "Закройте сторонние менеджеры геймпада или добавьте DS5SenseLink.exe в белый список HidHide, затем переподключите DualSense." },
    HIDHIDE_ACTIVE_HINT: { title: "Установлен драйвер HidHide (скрытие контроллеров)", summary: "DualSense сейчас не обнаружен, но в Windows установлена служба HidHide — она может скрывать контроллер от DS5SenseLink.", recommendation: "Добавьте DS5SenseLink.exe в белый список HidHide или временно отключите скрытие геймпада." },
    VIRTUAL_AUDIO_MIXER: { title: "Обнаружен виртуальный аудиомикшер (Voicemeeter / Sonar)", summary: "Активный виртуальный аудиомикшер может сводить 4-канальное USB-аудио DualSense в стерео.", recommendation: "Исключите 4-канальное устройство Wireless Controller (DualSense) из маршрутизации Voicemeeter или SteelSeries Sonar." },
  };
  const CONFLICT_EN = {
    USB_AFTER_BT_AUDIO_LOCKED: { title: "DualSense USB Audio Locked After Bluetooth", summary: "DualSense is connected via USB-C, but the 4-channel audio endpoint did not appear.", recommendation: "Hold the PS button for 10 seconds until the controller turns off, then reconnect USB-C and check Wireless Controller in Windows Sound." },
    HID_OPEN_BLOCKED: { title: "DualSense HID Access Blocked by Another App", summary: "Another app (DS4Windows, DSX, reWASD, Steam, or HidHide) holds exclusive access to the controller.", recommendation: "Close competing gamepad managers or whitelist DS5SenseLink.exe in HidHide, then reconnect DualSense." },
    HIDHIDE_ACTIVE_HINT: { title: "HidHide Driver Installed (Controller Cloaking)", summary: "No DualSense is visible, but the Windows HidHide service is installed and may be hiding the controller.", recommendation: "Add DS5SenseLink.exe to the HidHide allowlist or pause controller hiding." },
    VIRTUAL_AUDIO_MIXER: { title: "Virtual Audio Mixer Detected (Voicemeeter / Sonar)", summary: "An active virtual audio mixer may downmix the 4-channel DualSense USB audio bus to stereo.", recommendation: "Exclude the 4-channel Wireless Controller (DualSense) endpoint from Voicemeeter or SteelSeries Sonar." },
    COMPETING_HID_APPS: { title: "Competing Gamepad / Controller Utility Detected", summary: "Another controller mapper or utility is running and may conflict with DualSense HID access.", recommendation: "Close competing gamepad apps (DS4Windows, DSX, reWASD, DualSenseX, OpenDS) or pause them while using DS5SenseLink." },
  };
  const PATTERN_RU = [
    [/csrf/i, ERROR_CODE_RU.CSRF_INVALID],
    [/builtin.*protect|cannot delete.*builtin/i, ERROR_CODE_RU.PROFILE_BUILTIN_PROTECTED],
    [/already exists|duplicate.*profile/i, ERROR_CODE_RU.PROFILE_ALREADY_EXISTS],
    [/already installed/i, ERROR_CODE_RU.MOD_ALREADY_INSTALLED],
    [/manual install/i, ERROR_CODE_RU.MANUAL_INSTALL_REQUIRED],
    [/anti-?cheat/i, "Архив ZIP заблокирован: содержит защищённый каталог или файл античита (EasyAntiCheat / BattlEye)."],
    [/program files|protected.*dir|protected.*path|system.*dir|appdata/i, ERROR_CODE_RU.PROTECTED_PROGRAM_FILES],
    [/port\s*3240|rudesktop/i, ERROR_CODE_RU.PORT_FORBIDDEN],
    [/empty 0-byte/i, "Скачанный файл пуст (0 байт) — проверьте соединение и повторите попытку."],
    [/missing sha-?256|unverified.*github zip/i, "Релиз GitHub не содержит проверочную SHA-256 подпись — автоустановка заблокирована для безопасности."],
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
  const PROFILE_RU = {
    default: ["Сбалансированный (по умолчанию)", "Нейтральные курки, синяя подсветка PS, аудио-хаптика сохранена."],
    fps_shooter: ["Шутер (тактическая винтовка)", "Чёткий упор прицела на L2 и резкий спуск на R2."],
    racing_sim: ["Гонки (тормоз и ABS)", "Прогрессивная педаль тормоза на L2 и вибрация ABS 28 Гц на R2."],
    bow_adventure: ["Лук и приключения", "Плавный фокус на L2 и натяжение тетивы со срывом на R2."],
    cyberpunk_2077: ["Cyberpunk 2077 (автопрофиль)", "Плотный прицел на L2 и автоматическая отдача ПП на R2."],
    spiderman_pc: ["Marvel's Spider-Man (автопрофиль)", "Упругий выстрел паутиной на R2 и мягкий рывок на L2."],
    tlou_stealth: ["The Last of Us / Стелс-экшен", "Устойчивый прицел на L2 и чёткий лук/револьвер на R2 (для BT)."],
    rdr2_western: ["RDR2 (револьвер и лук)", "Тяжёлый прицел Dead-Eye на L2 и спуск револьвера на R2."],
    gta_action: ["GTA V / GTA VI (экшен и вождение)", "Прогрессивный тормоз/прицел на L2 и упругий газ/стрельба на R2."],
    survival_horror: ["Хоррор (SH2 / Alan Wake 2 / Dead Space)", "Тяжёлый напряжённый прицел на L2 и чёткий выстрел на R2."],
    action_rpg: ["Экшен-RPG (GoW / Ведьмак / FFXVI / Expedition 33)", "Упор блока/парирования на L2 и весомый удар на R2."],
    melee_souls: ["Souls и тяжёлый ближний бой (Elden Ring / Wukong)", "Чёткая стена парирования на L2 и заряженный удар на R2."],
  };
  const PRESET_RU = {
    off: "Выкл", fps_hair_trigger: "Короткий спуск (FPS)", heavy_rifle: "Тяжёлая винтовка",
    smg_burst: "Очередь ПП", bow_draw: "Натяжение лука", racing_brake: "Педаль тормоза",
    racing_abs: "Вибрация ABS", horse_gallop: "Галоп", returnal_dual_stage: "Двойной спуск (Returnal)",
  };
  const TRIG_MODE_RU = {
    off: "выкл", feedback: "упор", weapon: "спуск", vibration: "вибрация",
    bow: "лук", galloping: "галоп", machine: "пулемёт",
  };
  const SOURCE_RU = {
    DEFAULT: "По умолчанию", MANUAL_LAB: "Ручной", GAME_PROFILE: "Профиль игры",
    MOD_UDP: "Мод DSX", TELEMETRY: "Телеметрия", AUDIO_TRIGGER: "Звук→курки",
  };
  const VERDICT_RU = {
    recommended: "Рекомендуем", fallback: "Запасной", acceptable: "Допустимо",
    avoid: "Избегать", tradeoff: "С оговорками",
  };
  const LEVEL_RU = { ok: "ОК", info: "ИНФО", warn: "ВНИМАНИЕ", error: "ОШИБКА" };

  const hasCyrillic = (str) => /[А-Яа-яЁё]/.test(String(str || ""));
  const own = (obj, k) => (obj && Object.prototype.hasOwnProperty.call(obj, k) ? obj[k] : undefined);
  const formatProfileName = (p) => {
    const id = typeof p === "string" ? p : String((p && p.id) || "");
    const raw = typeof p === "object" && p && p.name ? String(p.name) : id;
    const hit = own(PROFILE_RU, id);
    return hit && !hasCyrillic(raw) ? hit[0] : raw;
  };
  const formatProfileDesc = (p) => {
    const id = String((p && p.id) || ""), raw = String((p && p.description) || "");
    const hit = own(PROFILE_RU, id);
    return hit && !hasCyrillic(raw) ? hit[1] : raw;
  };
  const formatPresetLabel = (key, mode) => `${own(PRESET_RU, key) || key} (${own(TRIG_MODE_RU, mode) || mode || ""})`;
  const formatTrigMode = (mode) => own(TRIG_MODE_RU, String(mode || "").toLowerCase()) || String(mode || "");
  const formatSource = (src) => own(SOURCE_RU, String(src || "").toUpperCase()) || String(src || "");
  const formatVerdict = (v) => own(VERDICT_RU, String(v || "").toLowerCase()) || String(v || "").toUpperCase();
  const formatDoctorLevel = (lvl) => own(LEVEL_RU, String(lvl || "").toLowerCase()) || String(lvl || "").toUpperCase();

  function translateReason(code, fallback = "") {
    const key = String(code || "").trim();
    if (!key) return fallback;
    const hit = own(REASON_RU, key) || own(REASON_RU, key.toLowerCase()) || own(DONGLE_WARN_RU, key);
    if (hit) return hit;
    if (hasCyrillic(key)) return key;
    return fallback || "Операция временно недоступна.";
  }
  const translateDongleWarning = (code) => {
    const key = String(code || "").trim();
    return own(DONGLE_WARN_RU, key) || (hasCyrillic(key) ? key : "Предупреждение адаптера DS5Dongle.");
  };

  const GENERIC_ERROR_CODES = new Set([
    "VALIDATION_ERROR", "BAD_REQUEST", "NOT_FOUND", "CONFLICT", "FORBIDDEN",
    "INTERNAL_ERROR", "UPSTREAM_ERROR", "SERVICE_UNAVAILABLE", "UPSTREAM_TIMEOUT",
  ]);
  function translateError(errOrMsg, errorCode = "") {
    const code = String(errorCode || (errOrMsg && errOrMsg.errorCode) || "").trim();
    const codeHit = code ? own(ERROR_CODE_RU, code) : undefined;
    if (codeHit && !GENERIC_ERROR_CODES.has(code)) return codeHit;
    const raw = typeof errOrMsg === "string" ? errOrMsg.trim() : String((errOrMsg && errOrMsg.message) || errOrMsg || "").trim();
    if (!raw) return codeHit || "Произошла неизвестная ошибка. Повторите попытку.";
    const rawHit = own(ERROR_CODE_RU, raw) || own(REASON_RU, raw);
    if (rawHit) return rawHit;
    if (hasCyrillic(raw)) return raw;
    for (let i = 0; i < PATTERN_RU.length; i += 1) {
      if (PATTERN_RU[i][0].test(raw)) return PATTERN_RU[i][1];
    }
    if (codeHit) return codeHit;
    const m = raw.match(/^HTTP\s+(\d{3})\b/i);
    if (m) {
      const st = Number(m[1]);
      if (st === 400) return "Некорректный запрос (HTTP 400). Проверьте введённые данные.";
      if (st === 403) return ERROR_CODE_RU.CSRF_FAILED;
      if (st === 404) return "Запрошенный объект или маршрут не найден (HTTP 404).";
      if (st === 409) return "Конфликт состояния (HTTP 409). Обновите данные и попробуйте снова.";
      if (st >= 500) return `Внутренняя ошибка локального сервера (HTTP ${st}).`;
    }
    return `Ошибка выполнения запроса: ${raw.slice(0, 140)}`;
  }

  function translateConflict(item) {
    if (!item || typeof item !== "object") return { title: currentLang === "en" ? "Warning" : "Предупреждение", summary: "", recommendation: "", hint: "" };
    const code = String(item.code || "").trim(), mappedEn = currentLang === "en" ? own(CONFLICT_EN, code) : null;
    if (mappedEn) return { ...item, ...mappedEn, hint: mappedEn.recommendation || mappedEn.summary };
    const mapped = own(CONFLICT_RU, code) || null;
    const title = item.title && hasCyrillic(item.title) ? String(item.title) : ((mapped && mapped.title) || String(item.title || code || "Предупреждение"));
    const summary = item.summary && hasCyrillic(item.summary) ? String(item.summary) : ((mapped && mapped.summary) || String(item.summary || ""));
    const recommendation = item.recommendation && hasCyrillic(item.recommendation) ? String(item.recommendation) : ((mapped && mapped.recommendation) || String(item.recommendation || ""));
    return { ...item, title, summary, recommendation, hint: recommendation || summary };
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
    if (s.includes("ZCP1") || /\bEDGE\b/.test(s)) return "⚠ DualSense Edge (CFI-ZCP1, AK8CFIZCP1) — 5–6 ч батарея, открытые баги DS5Dongle (#269/#285/#292)";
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

  function formatGrade(grade) { return own(GRADE_RU, String(grade || "").trim().toLowerCase()) || "Недостаточно данных"; }
  function formatGradeBadge(grade) {
    const g = String(grade || "").trim().toLowerCase();
    const cls = g === "excellent" || g === "good" ? "badge-ok"
      : (g === "warn" || g === "fair" ? "badge-warn" : (g === "degraded" || g === "poor" ? "badge-error" : "badge-info"));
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
    "tab-btn-overview": "Состояние геймпада, живая схема кнопок, подсветка, заряд и правила авто-уступки играм (Alt+1)",
    "tab-btn-triggers": "Ручная настройка сопротивления курков L2/R2 на графике, рисование кривых и запись (Alt+2)",
    "tab-btn-audio": "Преобразование звука игры в HD-вибрацию DualSense, эквалайзер и фильтр микрофона (Alt+3)",
    "tab-btn-telemetry": "Прямая телеметрия автосимуляторов (Forza, F1, Assetto Corsa, BeamNG): педали и тахометр (Alt+4)",
    "tab-btn-profiles": "Каталог игр, привязка профилей к .exe и выбор авто-уступки для каждой игры (Alt+5)",
    "tab-btn-mods": "Расширенный менеджер модов DualSense: скачивание, проверка SHA-256, установка и откат (Alt+6)",
    "tab-btn-dsx": "Локальный мост для модов формата DSX (UDP 6969) и журнал входящих пакетов (Alt+7)",
    "tab-btn-guide": "Советы по выбору кабеля USB-C, адаптера DS5Dongle и совместимости DualSense на ПК (Alt+8)",
    "tab-btn-doctor": "Диагностика ПК, проверка конфликтов Steam и звука, тест дрейфа стиков (Alt+9)",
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

  // --- DEEP RU <-> EN I18N ENGINE (ZERO-RELOAD, STRICT CSP, LOSSLESS WEAKMAP) ---
  let currentLang = "ru", hasQueryLang = false;
  try {
    const qLang = typeof URLSearchParams === "function" ? new URLSearchParams((window.location && window.location.search) || "").get("lang") : null;
    if (VALID_LANGS.has(qLang)) { currentLang = qLang; hasQueryLang = true; }
  } catch (_e) { /* ignore query */ }
  if (!hasQueryLang) {
    try {
      const sv = window.localStorage && window.localStorage.getItem(LS_LANG_KEY);
      if (VALID_LANGS.has(sv)) currentLang = sv;
    } catch (_e) { /* fail closed to ru */ }
  }

  function translateHealthAdvice(msg) {
    const raw = String(msg || "");
    if (currentLang === "en") return raw;
    for (let i = 0; i < HEALTH_ADVICE_RU.length; i += 1) {
      if (raw.startsWith(HEALTH_ADVICE_RU[i][0])) return HEALTH_ADVICE_RU[i][1];
    }
    return raw;
  }

  const EN_EXACT = {
    "DS5SenseLink — Адаптер DualSense для ПК, хаб модов и живая хаптика": "DS5SenseLink — DualSense PC Adapter, Mod Hub & Live Haptics",
    "Перейти к основному содержимому": "Skip to main content",
    "USB-C и BT · Авто-уступка · Хаптика и моды": "USB-C & BT · Auto-Yield · Haptics & Mods",
    "⚡ Простой": "⚡ Simple", "🛠️ Pro": "🛠️ Pro", "❓ Помощь": "❓ Help", "ПК готов ✓": "PC Ready ✓", "⚠ Внимание": "⚠ Attention",
    "Контроллер и связь": "Controller & Link", "Курки и запись": "Trigger Lab", "Аудио-хаптика": "Audio Haptics",
    "Телеметрия гонок": "Racing Telemetry", "Игры и профили": "Games & Profiles", "Каталог модов": "Mod Hub",
    "DSX UDP 6969": "DSX UDP 6969", "Гайд покупки": "Hardware Guide", "Диагностика ПК": "System Doctor",
    "Ваш DualSense": "Your DualSense", "Ощущения и автоматика": "Feel & Automation", "Демо-режим (без геймпада)": "Demo Mode (No Controller)",
    "Не подключён": "Disconnected", "Автоподстройка под игры": "Auto-Adapt to Games",
    "Сама включает нужный режим и вибрацию при запуске игры": "Automatically switches feel & haptics when a game launches",
    "Запуск с Windows": "Start with Windows", "Тихо запускается в трее вместе с ПК": "Starts quietly in the system tray with Windows",
    "Авто": "Auto", "Сам подбирает под игру": "Adapts to each game",
    "Шутер": "FPS", "Чёткий спуск R2 + прицел L2": "Crisp R2 trigger + L2 aim wall",
    "Гонки": "Race", "Педаль тормоза L2 + газ R2": "L2 brake pedal + R2 throttle",
    "Сюжет": "Story", "Мягкий отклик + вибрация": "Smooth resistance + haptics",
    "Эко": "Eco", "Тише и бережёт заряд": "Quieter & saves battery",
    "Сила курков": "Trigger Strength", "Сила вибрации": "Haptics Strength",
    "Насколько тугими будут L2 и R2": "How firm L2 and R2 triggers feel", "Общая интенсивность отдачи в руках": "Overall tactile feedback intensity",
    "⚡ Тест в руках": "⚡ Feel Test", "🛋️ Управление с дивана (выкл)": "🛋️ Couch Mode (OFF)", "🛋️ Управление с дивана (вкл)": "🛋️ Couch Mode (ON)",
    "⚡ Полигон ощущений — проверить эффекты в руках (6с)": "⚡ Feel Playground — test effects live (6s)",
    "🔫 Курок": "🔫 Trigger", "🏹 Лук": "🏹 Bow", "🏎️ ABS": "🏎️ ABS", "🌧️ Дождь": "🌧️ Rain", "⏹ Стоп": "⏹ Stop",
    "Поделиться настройками курков:": "Share trigger settings:", "📋 Скопировать код": "📋 Copy Code", "📥 Вставить код": "📥 Paste Code",
    "Короткий код хранит настройки L2/R2 — отправьте другу или вставьте чужой": "Short code stores L2/R2 feel — share with friends or paste theirs",
    "L2 (Прицел / Тормоз)": "L2 (Aim / Brake)", "R2 (Спуск / Газ)": "R2 (Trigger / Throttle)", "Свободен": "Idle",
    "Демо-режим (без геймпада) — проверка схемы и курков": "Demo Mode (no pad) — preview diagram & triggers",
    "Демо L2": "Demo L2", "Демо R2": "Demo R2", "Нажать ✕ / R1": "Press ✕ / R1", "Выйти из демо": "Exit Demo",
    "🧪 Попробовать без геймпада (Демо)": "🧪 Try without Controller (Demo)",
    "Беспроводной адаптер (DS5Dongle)": "Wireless Adapter (DS5Dongle)", "Не обнаружен": "Not detected", "🔄 Проверить адаптер": "🔄 Probe Adapter",
    "Мои игры и DualSense-моды": "My Games & DualSense Mods", "↻ Найти игры": "↻ Scan Games", "+ Своя игра": "+ Add Game", "📁 Папки игр": "📁 Folders",
    "Мост сам находит установленные игры, подбирает режим курков и показывает проверенные моды с подробным описанием и откатом в 1 клик.": "Automatically finds installed games, tunes trigger feel, and manages verified mods with 1-click rollback.",
    "Поиск по играм и лаунчерам...": "Search games & launchers...", "Все": "All", "Есть моды": "Has Mods", "Установлены": "Installed", "Родной USB": "Native USB", "Свои": "Custom",
    "📦 Установка архива с NexusMods (.zip)": "📦 Install NexusMods Archive (.zip)",
    "Перетащите скачанный .zip с NexusMods сюда или выберите файл — нужный мод определится сам.": "Drop a downloaded NexusMods .zip here or pick a file — the matching mod is auto-detected.",
    "Авто-определение по имени файла (*-<ID>-*.zip)": "Auto-detect from filename (*-<ID>-*.zip)",
    "❓ Простая справка DS5SenseLink": "❓ DS5SenseLink Quick Help", "🌓 Тема: Авто (ОС)": "🌓 Theme: Auto (OS)", "Скрыть справку": "Close Help",
    "Проверка ПК и конфликтов": "PC & Conflict Diagnostics", "↻ Перепроверить": "↻ Re-check", "Скрыть": "Close",
    "Подтверждение": "Confirmation", "Отмена": "Cancel", "Подтвердить": "Confirm", "Удалить": "Delete", "Сбросить": "Reset", "Откатить": "Rollback",
    "Интерактивный DualSense": "Interactive DualSense", "🩺 Тест геймпада": "🩺 Health Lab",
    "Двойное подключение (USB-C / Bluetooth)": "Dual Connection (USB-C / Bluetooth)",
    "Подсветка, вибрация и симулятор Mock": "Lightbar, Rumble & Mock Simulator",
    "Сбросить ручной слой": "Clear Manual Layer", "Применить на контроллер": "Apply to Controller", "Стоп вибрации": "Stop Rumble",
    "Левый мотор (60 Гц, тяжёлый)": "Left Motor (60 Hz Heavy)", "Правый мотор (160 Гц, лёгкий)": "Right Motor (160 Hz Light)",
    "Индикаторы игрока (LED 0..31)": "Player LEDs (5-bit 0..31)", "Сохранять аудио-хаптику (flag0 0x03 + flag2 0x04)": "Preserve Audio-Haptics (flag0 0x03 + flag2 0x04)",
    "Симулятор входов (Mock)": "Input Simulator (Mock)", "Авто-детект игр": "Auto Game Detection", "Принудительно отключить авто-уступку": "Force Override Auto-Yield",
    "Пульт кнопки Mute и DualSense Edge (0x0DF2)": "Mute Button Deck & DualSense Edge (0x0DF2)", "Обычный DualSense": "Standard DualSense",
    "Системная громкость (Core Audio)": "Windows Master Volume (Core Audio)", "Микрофон вкл/выкл": "Mic Mute", "Звук вкл/выкл": "Master Mute",
    "Громк. −5%": "Vol -5%", "Громк. +5%": "Vol +5%", "Сохранить пульт": "Save Deck",
    "Энергосбережение и динамическая подсветка": "Eco-Battery Guardian & Dynamic Lightbar", "Динамический Lightbar": "Dynamic Lightbar",
    "Снимать нагрузку курков при простое": "Idle Trigger Disarm", "Таймаут простоя (10..7200 с)": "Idle Disarm Timeout (10..7200 s)",
    "Авто-экономия батареи (BT)": "Auto Eco-Throttle (BT)", "Порог батареи Eco (%)": "Eco Battery Threshold (%)",
    "Индикатор заряда на 5 LED (опц.)": "5-LED Battery Fuel Bar (Opt-in)", "Вибро-пульс при разряде ≤15%": "Low-Battery Tactile Pulse (≤15%)",
    "Автоотключение BT (0 = Выкл, 5..180 мин)": "Auto BT Disconnect (0 = Off, 5..180 min)", "Сохранить эко-настройки": "Save Eco",
    "Отключить Bluetooth (без отвязки)": "Disconnect Bluetooth (Keep Pairing)", "Режим подсветки": "Lightbar Mode",
    "Яркость (0.1..1.0)": "Brightness (0.1..1.0)", "Макс. частота BT (1..10 Гц)": "BT Max Rate (1..10 Hz)", "Применить подсветку": "Apply Lightbar",
    "Мульти-контроллеры (P1–P4)": "Multi-Controller Hub (P1–P4)", "Обновить слоты": "Scan Slots", "Применить профиль": "Apply Profile",
    "Лаборатория курков (Nielk1 + защита опкодов)": "Trigger Lab (Nielk1 + Opcode Firewall)", "Правый (R2)": "Right (R2)", "Левый (L2)": "Left (L2)",
    "Сравнение двух пресетов (A/B)": "A/B Split Comparator", "DSB1/DSB2: Обмен кодами курков и профилей": "DSB1/DSB2: Shareable Trigger & Profile Recipes",
    "Применить A/B (L2/R2)": "Apply A/B (L2/R2)", "Поменять A↔B": "Swap A↔B", "Экспорт DSB1:/DSB2:": "Export DSB1:/DSB2:",
    "Копировать": "Copy", "Проверить код": "Verify Code", "Применить рецепт": "Apply Recipe",
    "Импортировать в профиль": "Import as Profile", "Сохранить текущие курки": "Save Current Lab",
    "Запись и воспроизведение сессии курков": "Trigger Session Recorder & Playback",
    "Аппаратный микшер DualSense и Тест каналов": "DualSense Hardware Mixer & Channel Test",
    "Громкость динамика (0..255)": "Speaker Volume (0..255)", "Громкость наушников (0..127)": "Headphone Volume (0..127)",
    "Усиление микрофона (0..64)": "Mic Gain (0..64)", "Маршрутизация аудио 1 (0..255)": "Audio Routing 1 (0..255)",
    "Маршрутизация аудио 2 (0..255)": "Audio Routing 2 (0..255)", "Яркость LED": "LED Brightness", "Ослабление моторов (0..255)": "Motor Power Reduction (0..255)",
    "Применить микшер": "Apply Mixer", "Изолированный тест каналов (VCM и USB-динамик)": "Isolated Channel Test (VCM & USB Speaker)",
    "VCM оба": "VCM Both", "USB-динамик L [только USB]": "USB Speaker L [USB-only]", "USB-динамик R [только USB]": "USB Speaker R [USB-only]",
    "Фильтр микрофона без щелчков (Mic DSP)": "Click-Proof Mic DSP", "Канал вывода": "Output Sink",
    "Захват процесса (Win11) и режим DSP T2": "Process Loopback (Win11) & DSP T2", "Обновить список": "Refresh List", "Применить источник": "Apply Source",
    "Сохранить DSP T2": "Save DSP T2", "Микро-щелчки курков VCM": "VCM Trigger Micro-Detents", "Сохранить щелчки": "Save Detents",
    "Индикатор переключения и обороты": "Shift-Light & RPM", "Расширения телеметрии: ралли и грузовики": "Sim Telemetry Extensions: Rally & Truck Sims",
    "Сервер гироскопа CemuHook / DSU UDP (:26760)": "CemuHook / DSU Motion UDP Server (:26760)", "Запустить сервер DSU": "Start DSU Server", "Остановить": "Stop",
    "Остановлен": "Stopped", "Порт UDP": "UDP Port", "Активных клиентов": "Active Clients", "Отправлено пак.": "Packets Sent", "Отброшено (ошибка CRC)": "Dropped (Bad CRC)",
    "Активировать": "Activate", "Клонировать": "Clone", "Активен": "Active", "Встроенный": "Built-in", "Изменён": "Modified", "Свой": "Custom",
    "Родной DualSense (USB)": "Native DualSense (USB)", "Прямой HID-мод": "Direct-HID Mod", "Гироскоп DSU": "DSU Motion", "Автопрофиль": "Auto-Profile",
    "Проверен": "Verified", "Сообщество": "Community", "Официальный NexusMods": "Nexus Compliant", "Релиз GitHub ↗": "GitHub Release ↗",
    "Открыть NexusMods ↗": "Open NexusMods ↗", "Запрос статуса (Тип 11)": "Ping Status (Type 11)", "Сброс (Тип 7)": "Reset (Type 7)",
    "Диагностика среды Windows (только чтение)": "Windows Environment Doctor (Read-Only)", "Обновить диагностику": "Re-run Diagnostics",
    "📦 Скачать пакет диагностики": "📦 Support Bundle", "📋 Отчёт (MD)": "📋 Report (MD)", "⬇ JSON": "⬇ JSON",
    "ВНИМАНИЕ": "WARN", "ИНФО": "INFO", "ОК": "OK", "ОШИБКА": "ERROR",
    "Лаборатория здоровья геймпада и Zero-PII паспорт": "Controller Health Lab & Zero-PII Passport",
    "Частота опроса": "Polling Hz", "Потери пакетов %": "RF/USB Drops %", "Джиттер ОС p95": "OS Jitter p95", "Калибровка IMU 0x05": "IMU Calib 0x05",
    "Активна (0x05)": "Active (0x05)", "Стандартная": "Fallback", "IMU 0x05: Активна": "IMU 0x05: Active", "IMU 0x05: Стандарт": "IMU 0x05: Fallback",
    "Левый стик (дрейф / круг / отскок)": "Left Stick (Drift / Circ / Snap)", "Правый стик (дрейф / круг / отскок)": "Right Stick (Drift / Circ / Snap)",
    "Безопасный тест курков и моторов (только 0x05 / 0x21)": "Safe Actuator Bench (Official 0x05 / 0x21 + Rumble)",
    "Выкл (0x05)": "Off (0x05)", "L2 Мягко (0x21)": "L2 Soft (0x21)", "R2 Мягко (0x21)": "R2 Soft (0x21)",
    "Оба средне": "Both Med", "Вибро L": "Rumble L", "Вибро R": "Rumble R", "Сбросить замеры": "Reset Lab",
    "Zero-PII паспорт здоровья (безопасно для отчётов и багрепортов)": "Zero-PII Health Passport (Safe for Reports)",
    "Показать паспорт": "Show Passport", "Копировать Markdown": "Copy Markdown", "Скачать JSON": "Download JSON",
    "Сбросить данные замеров?": "Reset Health Lab Data?", "Недостаточно данных (< 50 кадров)": "Insufficient data (< 50 frames)",
    "Отлично": "Excellent", "Хорошо": "Good", "Есть замечания": "Warn", "Требует внимания": "Needs Attention", "Удовлетворительно": "Fair",
    "Сбор данных": "Sampling", "Рекомендуем": "Recommended", "Запасной": "Fallback", "Допустимо": "Acceptable", "Избегать": "Avoid", "С оговорками": "Tradeoff",
    "Сбалансированный (по умолчанию)": "Default Balanced", "Шутер (тактическая винтовка)": "FPS Tactical Rifle",
    "Гонки (тормоз и ABS)": "Racing Brake & ABS", "Лук и приключения": "Bow & Adventure",
    "Cyberpunk 2077 (автопрофиль)": "Cyberpunk 2077 (Auto-Profile)", "Marvel's Spider-Man (автопрофиль)": "Marvel's Spider-Man (Auto-Profile)",
    "The Last of Us / Стелс-экшен": "The Last of Us / Stealth Action", "RDR2 (револьвер и лук)": "RDR2 Western Revolver & Bow",
    "GTA V / GTA VI (экшен и вождение)": "GTA V / GTA VI Action & Driving", "Хоррор (SH2 / Alan Wake 2 / Dead Space)": "Survival Horror (SH2 / Alan Wake 2 / Dead Space)",
    "Экшен-RPG (GoW / Ведьмак / FFXVI / Expedition 33)": "Action RPG (GoW / Witcher / FFXVI / Expedition 33)",
    "Souls и тяжёлый ближний бой (Elden Ring / Wukong)": "Souls & Heavy Melee (Elden Ring / Wukong)",
    "Выйти из Mock-симулятора": "Exit Mock Simulator", "Активен Mock-симулятор (без физического DualSense)": "Mock Simulator active (no physical DualSense)",
    "Открыть оверлей OBS (/overlay) ↗": "Open OBS Overlay (/overlay) ↗", "Открыть HUD ↗": "Open HUD ↗", "📋 Копировать URL для OBS": "📋 Copy OBS URL",
    "Макет": "Layout", "Тема": "Theme", "Размытие": "Blur", "Прозрачность": "Opacity", "Масштаб": "Scale", "Скрывать оффлайн": "Hide Offline", "Язык HUD": "HUD Language",
    "TX пакетов": "TX Packets", "Гироскоп": "Gyroscope", "Активная игра": "Active Game",
    "Последний HID-пакет (HEX):": "Latest HID Packet (HEX):", "Оборудование / Прошивка / MAC:": "Hardware / Firmware / MAC:",
    "Активный мост": "Active Bridge", "Режим связи (Mock тест)": "Connection Mode (Mock Test)",
    "Mock (профили без авто-уступки)": "Mock (Profiles without Yield)", "USB-C / DS5Dongle (авто-уступка)": "USB-C / DS5Dongle (Auto-Yield)",
    "Bluetooth (Автопрофиль + BT 0x32)": "Bluetooth (Auto-Profile + BT 0x32)", "Цвет Lightbar (RGB)": "Lightbar Color (RGB)",
    "Индикатор Mute LED": "Mute LED Indicator", "Выкл (0x00)": "Off (0x00)", "Горит (0x01)": "On (0x01)", "Пульсация (0x02)": "Pulse (0x02)",
    "Сим. левого стика X": "Sim. Left Stick X", "Сим. левого стика Y": "Sim. Left Stick Y",
    "Нет действия": "No Action", "Отключить / включить микрофон": "Toggle Mic Mute", "Отключить / включить звук": "Toggle Master Mute",
    "Следующий профиль": "Cycle Profile", "Живая хаптика вкл/выкл": "Toggle Live Haptics",
    "Включить пульт кнопки Mute и Edge (Opt-in)": "Enable Mute Button & Edge Deck (Opt-in)",
    "Короткое нажатие Mute": "Mute Short Press", "Долгое нажатие Mute": "Mute Long Press",
    "Edge: левый лепесток": "Edge Left Paddle", "Edge: правый лепесток": "Edge Right Paddle",
    "Синхронизация Mute LED": "Sync Mute LED", "Edge: Fn + D-Pad ↑/↓ громкость": "Edge: Fn + D-Pad ↑/↓ Volume",
    "Core Audio COM · без SendInput": "Core Audio COM · Zero-SendInput", "BT ≤10 Гц · без отвязки": "BT ≤10 Hz · Zero-Unpair",
    "Статический": "Static", "Индикатор батареи": "Battery Indicator", "Пульсация зарядки": "Charging Pulse", "Аудио-реактивный": "Audio-Reactive",
    "До 4 DualSense": "Up to 4 DualSense", "Профиль слота ": "Slot Profile ",
    "0xFC–0xFE заблокированы": "0xFC–0xFE Blocked", "Сторона триггера": "Trigger Side", "Пресет": "Preset",
    "— выбрать пресет —": "— select preset —", "Режим / Опкод": "Mode / Opcode",
    "0x05 Выкл": "0x05 Off", "0x21 Упор (офиц.)": "0x21 Feedback (official)", "0x25 Спуск (офиц.)": "0x25 Weapon (official)",
    "0x26 Вибрация (офиц.)": "0x26 Vibration (official)", "0x22 Лук (расшир.)": "0x22 Bow (extended)",
    "0x23 Галоп (расшир.)": "0x23 Galloping (extended)", "0x27 Пулемёт (расшир.)": "0x27 Machine (extended)",
    "Позиция старта (0..9)": "Start Position (0..9)", "Конечная позиция (0..9)": "End Position (0..9)",
    "Сила (0..8)": "Strength (0..8)", "Частота, Гц (0..255)": "Frequency, Hz (0..255)",
    "Срыв тетивы (Лук, 1..8)": "Snap Force (Bow, 1..8)", "1-й такт (Галоп, 0..6)": "First Foot (Galloping, 0..6)",
    "2-й такт (Галоп, 1..7)": "Second Foot (Galloping, 1..7)", "Амплитуда A (Пулемёт, 0..7)": "Amp A (Machine, 0..7)",
    "Амплитуда B (Пулемёт, 0..7)": "Amp B (Machine, 0..7)", "Период (Пулемёт, 0..255)": "Period (Machine, 0..255)",
    "Кривая из 10 зон (опц., 10 чисел 0..8)": "10-Zone Curve (opt., 10 numbers 0..8)",
    "Применить триггер": "Apply Trigger", "Отключить оба (0x05)": "Turn Off Both (0x05)",
    "Кривая сопротивления (10 зон) и Рекордер": "Force Curve (10 Zones) & Recorder", "Готов": "Ready",
    "● Запись": "● Record", "■ Стоп": "■ Stop", "▶ Воспроизвести": "▶ Replay", "Экспорт JSON": "Export JSON", "Импорт JSON": "Import JSON",
    "Интерактивный 10-зонный редактор триггера": "Interactive 10-Zone Trigger Painter", "Сторона": "Side", "Режим зон": "Zone Mode",
    "0x21 Упор (10 зон)": "0x21 Feedback (10 Zones)", "0x26 Вибрация (10 зон)": "0x26 Vibration (10 Zones)",
    "↶ Отмена": "↶ Undo", "↷ Повтор": "↷ Redo", "Стена": "Wall", "Курок FPS": "FPS Trigger",
    "S-кривая": "S-Curve", "Рампа (0..8)": "Ramp (0..8)", "Очистить (0)": "Clear (0)", "Применить 10 зон": "Apply 10 Zones",
    "A/B Сравнение (L2 vs R2) и Обмен DSB1:": "A/B Compare (L2 vs R2) & DSB1/DSB2 Share",
    "Пресет A → L2": "Preset A → L2", "Пресет B → R2": "Preset B → R2", "Источник экспорта": "Export Source",
    "Текущие курки": "Current Triggers", "Сохранить как ID (опц.)": "Save as ID (opt.)", "Имя при сохранении (опц.)": "Save Name (opt.)",
    "Живой поток аудио-хаптики (USB 4-кан. WASAPI и BT 0x32)": "Live Audio-to-Haptics Stream (USB 4-ch WASAPI & BT 0x32)",
    "Авто (USB 4-кан. / BT 0x32 / Mock)": "Auto (USB 4-ch / BT 0x32 / Mock)",
    "USB 4-кан. WASAPI (только родной 4+ кан.)": "USB 4-ch WASAPI (Native 4+ ch only)",
    "Кроссовер ФНЧ (Гц)": "LPF Crossover (Hz)", "Усиление хаптики": "Haptics Gain",
    "▶ Запустить Live поток": "▶ Start Live Stream", "■ Остановить поток": "■ Stop Stream",
    "Сохранить кроссовер": "Save Crossover", "Импульс 4-ch + BT TLV": "Test Burst 4-ch + BT TLV",
    "VCM левый RMS": "VCM Left RMS", "VCM правый RMS": "VCM Right RMS", "Кадров Live": "Live Frames",
    "BT 0x32 пак.": "BT 0x32 Pkts", "Импульс RMS L/R": "Burst RMS L/R", "Захват звука": "Loopback",
    "Захват процесса": "Process Loopback", "Системный звук": "System Loopback",
    "Шумодав: закрыт": "Gate: Closed", "HPF срез (Гц)": "HPF Cutoff (Hz)",
    "Порог открытия (дБFS)": "Open Threshold (dBFS)", "Порог закрытия (дБFS)": "Close Threshold (dBFS)",
    "Мягкое усиление (дБ)": "Soft-Clip Boost (dB)", "Тест: Речь + 45 Гц гул": "Test: Speech + 45 Hz Hum",
    "Тест: Тихий фон": "Test: Quiet Noise", "Вход RMS": "Input RMS", "Выход RMS": "Output RMS", "Усиление гейта": "Gate Gain", "Пик": "Peak",
    "Высокая (0x00)": "High (0x00)", "Средняя (0x01)": "Medium (0x01)", "Низкая (0x02)": "Low (0x02)",
    "Наушники (0x08)": "Headphones (0x08)", "Динамик+Наушники (0x28)": "Speaker+Headphones (0x28)", "Динамик (0x38)": "Speaker (0x38)",
    "Источник захвата процесса": "Process Loopback Source", "Вся система (системный звук)": "Whole System (System Loopback)",
    "Режим обработки аудио-хаптики": "Audio-Haptics DSP Mode", "Стандартный ФНЧ": "Standard LPF",
    "T2: Удары + подавление диалогов (Win10/11)": "T2: Transients + Center-Duck (Win10/11)",
    "Подавление диалогов (Center-Duck)": "Center-Duck (Dialogue Suppression)", "Акцент ударов (Transient Boost)": "Transient Boost (Impact Punch)",
    "T2: Удары и подавление диалогов": "T2: Transients & Center-Duck DSP",
    "Точки щелчка (16..245)": "Detent Points (16..245)", "Сила импульса": "Pulse Strength", "Частота импульса (Гц)": "Pulse Frequency (Hz)",
    "Щелчок при отпускании": "Fire on Release", "Щелчков L2": "L2 Clicks", "Щелчков R2": "R2 Clicks",
    "Приёмники телеметрии (Forza / F1 / AC / AC EVO / BeamNG)": "Racing Telemetry Listeners (Forza / F1 / AC / AC EVO / BeamNG)",
    "▶ Запустить приёмники": "▶ Start Listeners", "■ Остановить и отпустить триггеры": "■ Stop & Release Triggers",
    "Источник": "Source", "Скорость": "Speed", "Обороты / Пер.": "RPM / Gear", "Тахометр (RPM)": "Tachometer (RPM)",
    "Давление тормоза (L2)": "Brake Pressure (L2)", "Симулятор телеметрии (тест триггеров без запуска игры)": "Telemetry Simulator (Test Without Game)",
    "Симулятор": "Simulator", "Скорость (км/ч)": "Speed (km/h)", "Тормоз (0..1)": "Brake (0..1)",
    "ABS активен (L2 вибр.)": "ABS Active (L2 Pulse)", "TC / Пробуксовка (R2)": "TC / Wheelspin (R2)",
    "Ручник (голубая подсветка)": "Handbrake (Cyan Lightbar)", "Отправить кадр телеметрии": "Send Telemetry Frame",
    "Пауза гонки (IsRaceOn=0, авто-сброс)": "Pause Race (IsRaceOn=0, Auto-Reset)",
    "Калиброванный гироскоп (Pitch / Yaw / Roll)": "Calibrated Gyro (Pitch / Yaw / Roll)",
    "Калиброванный акселерометр (X / Y / Z)": "Calibrated Accel (X / Y / Z)",
    "Сканер установленных игр (Read-Only: 9 лаунчеров + папки)": "Installed Games Scanner (Read-Only: 9 Launchers + Folders)",
    "Найти установленные игры": "Scan Installed Games", "Профили контроллера": "Controller Profiles",
    "⬇ Бэкап": "⬇ Backup", "⬆ Импорт": "⬆ Import", "База: встроенная": "Catalog: Built-in", "↻ Обновить с GitHub": "↻ Sync from GitHub",
    "Поиск игры / .exe": "Search Game / .exe", "Режим": "Mode", "Все режимы": "All Modes",
    "+ Добавить свою игру (.exe)": "+ Add Custom Game (.exe)", "Название игры": "Game Title",
    "EXE-файлы (через запятую)": "EXE Names (comma-separated)", "Режим моста": "Bridge Mode", "Профиль триггеров": "Trigger Profile",
    "Примечание (опц.)": "Notes (opt.)", "Сохранить свою игру": "Save Custom Game", "🎯 Выбрать из запущенных": "🎯 Pick Running App",
    "Каталог модов и прошивок": "Mod & Firmware Catalog", "Поиск модов": "Search Mods", "Фильтр категории": "Category Filter",
    "Все источники (GitHub + NexusMods)": "All Sources (GitHub + NexusMods)", "Уровень 1: GitHub Releases": "Tier 1: GitHub Releases",
    "Уровень 2: NexusMods (Официальные ссылки)": "Tier 2: NexusMods (Official Links)",
    "API-ключ NexusMods Premium (опц., на сессию)": "NexusMods Premium API Key (opt., session-only)",
    "Не сохраняется на диск": "Never saved to disk", "⬇ Скачать выбранные моды": "⬇ Download Selected Mods",
    "Выбрать набор RDR2 + DS5Dongle": "Select RDR2 + DS5Dongle Bundle", "Снять галочки": "Clear Selection",
    "↻ Обновить каталог": "↻ Refresh Catalog", "+ Добавить свой мод (GitHub / NexusMods)": "+ Add Custom Mod (GitHub / NexusMods)",
    "Локальный импорт .zip, установка и откат": "Local .zip Import, Install & Rollback", "Обновить": "Refresh",
    "Установить с бэкапом": "Install with Backup", "Актуальная": "Latest", "⭐ Рекомендуем": "⭐ Recommended", "Только сюжет": "Story Only",
    "Скачанные": "Downloaded", "Принято": "Received", "Отклонено": "Rejected", "Блок. опкодов": "Blocked Opcodes",
    "Тест: спуск R2": "Test: R2 Weapon", "Тест: неон RGB": "Test: Neon RGB", "Тест: вибрация v3.1": "Test: Rumble v3.1",
    "Тест фаервола (0xFE)": "Test Firewall (0xFE)", "Журнал DSX UDP пакетов": "DSX UDP Packet Log", "Нет событий.": "No events yet.",
    "Инспектор пакетов F8-Wiretap (арбитраж, HID и DSX)": "F8-Wiretap Inspector (Arbitration, HID Diff & DSX)",
    "Только чтение · Zero-PII": "Read-Only · Zero-PII", "Только чтение · 0 записей NVS · Zero-PII": "Read-Only · 0 NVS Writes · Zero-PII",
    "Кольцевой буфер 100": "Ring Buffer 100", "Включить запись F8-Wiretap (опц.)": "Enable F8-Wiretap Recording (Opt-in)",
    "Фильтр канала": "Channel Filter", "Все каналы": "All Channels", "Арбитраж": "Arbitration", "Изменения HID": "HID Diff",
    "В буфере": "Buffered", "Последний №": "Latest #seq", "Вытеснено": "Dropped", "Очистить": "Clear",
    "Гайд покупки DualSense и беспроводного подключения на ПК": "DualSense & PC Wireless Hardware Guide",
    "Топ выбор: BDM-060 (CFI-ZCT2W)": "Top Pick: BDM-060 (CFI-ZCT2W)",
    "Проверка ревизии по модели / серийному номеру с коробки": "Check Board Revision by Model / Box Serial",
    "Результат проверки": "Lookup Result", "Введите модель или серийник": "Enter model or serial number",
    "Сравнение ревизий DualSense": "DualSense Board Revisions Comparison",
    "Двойное подключение (Провод + Беспровод) на Windows": "Dual Connection (Wired + Wireless) on Windows",
    "🎯 Авто": "🎯 Auto", "🔫 Шутер": "🔫 FPS", "🏎️ Гонки": "🏎️ Race", "🎬 Сюжет": "🎬 Story", "🍃 Эко": "🍃 Eco",
    "Упор курка": "Trigger Resistance", "Спуск оружия": "Weapon Trigger", "Выстрел": "Fired", "Вибрация": "Vibrating",
    "Демо-режим · Двигайте ползунки ниже, чтобы проверить схему курков": "Demo Mode · Drag sliders below to preview triggers & layout",
    "Активны ручные настройки из Pro Lab": "Manual Pro Lab override active", "Вернуть Авто": "Return to Auto",
    "Нажмите «↻ Найти игры» или добавьте локальную папку через «📁 Папки игр».": "Click \"↻ Scan Games\" or add a folder via \"📁 Folders\".",
    "Мод": "Mod", "ZIP-архив": "ZIP Archive", "Авто-определение по имени архива .zip с NexusMods": "Auto-detect from NexusMods .zip filename",
    "🧪 Активен Mock-симулятор (без физического DualSense)": "🧪 Mock Simulator active (no physical DualSense)",
    "DualSense (Mock-симулятор)": "DualSense (Mock Simulator)",
    "RDR2 Direct-HID (мод OldKrab)": "RDR2 Direct-HID (OldKrab Mod)", "Control (Direct-HID мод)": "Control (Direct-HID Mod)",
    "Выберите тест триггера или вибромотора; Выкл (0x05) немедленно снимает нагрузку.": "Choose a trigger or rumble step; Off (0x05) immediately releases load.",
    "Диагностика опроса HID, дрейфа, круговой ошибки (36 секторов), отскока и безопасный тест актуаторов. Никогда не пишет в NVS/EEPROM контроллера.": "Read-only HID polling, stick drift, 36-sector circularity, snapback & safe actuator bench. Never writes to controller NVS/EEPROM.",
    "Нажмите «Показать паспорт» для генерации Zero-PII отчёта (MAC, серийный номер и локальные пути исключены).": "Click \"Show Passport\" to generate a Zero-PII report (MAC, serial number & local paths excluded).",
    "По ": "Over ", " мост автоматически уступает HID и 4-кан. WASAPI нативным играм (TLOU 1/2, GTA V Enhanced, KCD II, DOOM: The Dark Ages). По обычному ": " the bridge automatically yields HID & 4-ch WASAPI to native games (TLOU 1/2, GTA V Enhanced, KCD II, DOOM: The Dark Ages). Over standard ",
    " автоматически включает профиль и BT 0x32 Audio-to-Haptics.": " it automatically activates your profile and BT 0x32 Audio-to-Haptics.",
    "Силуэт геймпада": "Controller Silhouette", "Вкл (show=...,pad)": "On (show=...,pad)", "Выкл": "Off", "Откл": "Off", "Конфликт": "Conflict",
    "Окно приложения и горячие клавиши": "App Window & Global Hotkeys", "Трей: активен": "Tray: Active", "Трей: не запущен": "Tray: Not running",
    "Режим открытия интерфейса": "UI Launch Mode", "Обычная вкладка браузера": "Regular Browser Tab", "Сбросить по умолчанию": "Reset to Defaults",
    "Отдельное окно приложения (Edge/Chrome --app)": "Standalone App Window (Edge/Chrome --app)",
    "Включить глобальные хоткеи в играх (Win32 RegisterHotKey, опц.)": "Enable global in-game hotkeys (Win32 RegisterHotKey, opt-in)",
    "Пауза / продолжить мост": "Pause / Resume Bridge", "Переключить пресет (Авто→Шутер→…)": "Cycle Preset (Auto→FPS→…)",
    "Вкл/выкл Audio-to-Haptics": "Toggle Audio-to-Haptics", "Сохранить настройки окна и хоткеев": "Save Window & Hotkey Settings",
    "Проверка наличия Edge / Chrome…": "Checking Edge / Chrome availability…",
    "Глобальные хоткеи Win32 RegisterHotKey выключены по умолчанию (0 хуков клавиатуры, безопасно для античитов). Кликните поле и нажмите Ctrl/Alt + клавишу.": "Win32 RegisterHotKey global hotkeys are off by default (zero keyboard hooks, anti-cheat safe). Click a field and press Ctrl/Alt + key.",
    "Edge / Chrome найден — режим отдельного окна доступен.": "Edge / Chrome found — standalone app window mode is available.",
    "Edge / Chrome не найден — будет использована вкладка браузера по умолчанию.": "Edge / Chrome not found — default browser tab will be used.",
    "В окне интерфейса: Shift+Esc — мгновенный стоп курков (0x05) и моторов · Alt+1..9 — переключение вкладок Pro.": "In-UI shortcuts: Shift+Esc — instant trigger (0x05) & rumble stop · Alt+1..9 — switch Pro tabs.",
    "Настройки окна приложения и горячих клавиш сохранены.": "App window & hotkey settings saved.",
    "Настройки окна и хоткеев сброшены по умолчанию.": "App window & hotkey settings reset to defaults.",
    "Экстренный сброс: курки (0x05) и вибрация отключены.": "Panic reset: triggers (0x05) and rumble disabled.",
    "Список базы игр": "Game database list", "Отменить": "Undo", "⏸ Пауза моста": "⏸ Pause Bridge", "▶ Продолжить": "▶ Resume",
    "🎵 Живая хаптика: Выкл": "🎵 Live Haptics: Off", "🎵 Живая хаптика: Вкл": "🎵 Live Haptics: On", "🎵 Хаптика: Выкл": "🎵 Haptics: Off", "🎵 Хаптика: Вкл": "🎵 Haptics: On",
    "❓ Справка": "❓ Help", "📦 Скачать пакет диагностики": "📦 Download Support Bundle", "⌨️ Горячие клавиши и быстрые команды": "⌨️ Keyboard & Global Hotkeys",
    "Ожидание геймпада": "Waiting for controller", "Подключён (USB-C)": "Connected (USB-C)", "Подключён (Bluetooth)": "Connected (Bluetooth)", "Подключён (DS5Dongle)": "Connected (DS5Dongle)", "Демо-режим (Mock)": "Demo Mode (Mock)",
    "Сопротивление": "Resistance", "Упор": "Stop", "Рабочий стол": "Desktop", "🔋 ошибка": "🔋 error", "Комбинации с геймпада (Couch Mode)": "Gamepad Shortcuts (Couch Mode)",
    "Включить комбинации (Mute + D-Pad / Touchpad / Options)": "Enable combos (Mute + D-Pad / Touchpad / Options)", "Управлять этим окном с геймпада (D-Pad, ✕, ○, L1/R1)": "Navigate this window with gamepad (D-Pad, ✕, ○, L1/R1)",
    "Комбинации с кнопкой Mute работают поверх любой игры, навигация — только пока открыто это окно.": "Mute combos work over any game; UI navigation only while this window is open.",
    "Переключить один из 5 режимов (Авто / Шутер / Гонки / Сюжет / Эко)": "Switch between 5 presets (Auto / FPS / Race / Story / Eco)", "Усилить или ослабить вибрацию": "Increase or decrease haptics",
    "Включить или поставить на паузу вибрацию по звуку": "Toggle live audio-to-haptics", "Аккуратно отключить геймпад по Bluetooth": "Gracefully disconnect Bluetooth controller",
    "Быстрая смена режима (для DualSense Edge)": "Quick preset cycle (DualSense Edge)", "Выбор кнопок в этом окне (только когда окно открыто на экране)": "Select buttons in this window (only while visible)",
    "🛋️ Управление с дивана (выключено по умолчанию)": "🛋️ Couch Mode (off by default)", "Обе функции выключены по умолчанию, чтобы сочетания кнопок никогда не мешали в играх. Не имитирует клавиатуру или мышь.": "Both options are off by default so combos never interfere in games. Does not emulate keyboard or mouse.",
    "Включить сочетания на геймпаде (кнопка Mute + крестовина / Edge Fn)": "Enable gamepad combos (Mute + D-Pad / Edge Fn)", "Включить навигацию по окну геймпадом (только когда окно активно)": "Enable gamepad UI navigation (only while this window is focused)",
    "Геймпад не подключён · Подключите DualSense — мост подхватит его сам": "Controller disconnected · Connect DualSense — bridge detects it automatically", "Пауза моста (Yield) · Курки отпущены вручную": "Bridge Paused (Yield) · Triggers released manually",
    "Демо-режим · Двигайте ползунки ниже, чтобы проверить схему курков": "Demo Mode · Move sliders below to preview trigger curves", "Что такое «Авто-уступка игре» (Auto-Yield)?": "What is Auto-Yield?", "5 режимов и 2 ползунка": "5 presets & 2 sliders", "Кабель USB-C / DS5Dongle или Bluetooth?": "USB-C / DS5Dongle vs Bluetooth?",
    "Моды, иконки и «Вспомогательные загрузчики»": "Mods, icons & helper loaders", "Когда нужен режим «🛠️ Pro»?": "When to use Pro mode?",
    "Когда у игры есть встроенная поддержка DualSense или установлен прямой мод, мост сам временно уступает ей геймпад, чтобы не было двойных нажатий и конфликтов. После выхода из игры мост автоматически возвращается к работе.": "When a game has native DualSense support or a direct mod, the bridge yields automatically to avoid double inputs and resumes after exit.",
    "«Авто» сам подстраивает ощущения под запущенную игру; «Шутер», «Гонки», «Сюжет» и «Эко» позволяют задать характер курков вручную. Ползунки меняют силу сопротивления и отдачи, а кнопка «⚡ Тест в руках» отправляет короткий безопасный импульс.": "Auto adapts feel to the active game; FPS, Race, Story, and Eco set trigger feel manually. Sliders tune strength and Test Feel sends a short pulse.",
    "По кабелю USB-C или через адаптер DS5Dongle доступны HD-вибрация по звуку игры и родная поддержка DualSense в играх. По Bluetooth работают автопрофили и беспроводная вибрация.": "USB-C or DS5Dongle unlocks 4-ch HD audio haptics and native DualSense passthrough. Bluetooth supports auto-profiles and wireless haptics.",
    "Для одной игры часто есть два дополняющих мода — например, адаптивные курки + иконки PlayStation (✕ ○ □ △); их удобно ставить вместе. «Вспомогательные загрузчики» нужны только отдельным модам. Перед входом в онлайн (GTA Online, Red Dead Online) всегда нажимайте «Откатить» в 1 клик.": "Games often pair adaptive triggers with PlayStation icons. Helper loaders are only needed by specific mods. Always click Rollback before entering Online modes.",
    "Простой режим закрывает большинство задач автоматически. Переключайтесь в «🛠️ Pro», если хотите вручную рисовать графики курков, настраивать аудио-эквалайзер, гоночную телеметрию или глубокую диагностику ПК.": "Simple mode handles most tasks automatically. Switch to Pro for custom trigger curves, audio EQ, racing telemetry, and deep PC diagnostics.",
    "Вкладки Pro: Alt+1..Alt+9 · Экстренный стоп: Alt+0 / Shift+Esc · Справка: ? · Закрыть окно: Esc": "Pro tabs: Alt+1..Alt+9 · Panic stop: Alt+0 / Shift+Esc · Help: ? · Close: Esc",
    "Таймаут удержания DSX (TTL)": "DSX Lease Timeout (TTL)", "5 с (по умолчанию)": "5 s (default)", "15 с": "15 s", "60 с": "60 s", "Sticky (до выхода из игры)": "Sticky (until game exit)",
    "⚙ Открыть звук Windows": "⚙ Open Windows Sound", "DSX UDP TTL: Sticky (удерживается до выхода из игры или сброса).": "DSX UDP TTL: Sticky (held until game exit or reset).",
    "USB-аудио DualSense заблокировано после Bluetooth": "DualSense USB Audio Locked After Bluetooth", "Доступ к DualSense занят другой программой": "DualSense HID Access Blocked by Another App", "Установлен драйвер HidHide (скрытие контроллеров)": "HidHide Driver Installed (Controller Cloaking)",
    "После перехода с Bluetooth на кабель USB-C 4-канальное аудиоустройство DualSense не активировалось.": "After switching from Bluetooth to USB-C, the 4-channel DualSense audio endpoint did not appear.",
    "Удерживайте кнопку PS 10 секунд до полного выключения геймпада, затем заново подключите кабель USB-C и проверьте устройство Wireless Controller в звуке Windows.": "Hold the PS button for 10 seconds until the controller turns off, then reconnect USB-C and verify Wireless Controller in Windows Sound.",
  };

  const EN_RX = [
    [/^WS:\s*подключено$/i, "WS: Connected"], [/^WS:\s*подключение…$/i, "WS: Connecting…"], [/^WS:\s*переподключение…$/i, "WS: Reconnecting…"],
    [/^Игра:\s*(.+?)\s*·\s*Игра сама управляет DualSense(.*)$/i, "Game: $1 · Native DualSense$2"], [/^Игра:\s*Рабочий стол\s*·\s*Мост активен$/i, "Game: Desktop · Bridge active"], [/^Игра:\s*(.+?)\s*·\s*Мост активен$/i, "Game: $1 · Bridge active"],
    [/^Игра:\s*(.+?)\s*·\s*Пауза(.*)$/i, "Game: $1 · Paused$2"], [/^Игра:\s*(.+?)\s*·\s*Уступка(.*)$/i, "Game: $1 · Yield$2"], [/^Ожидание:\s*(.+)$/i, "Standby: $1"], [/^L2:\s*Свободен$/i, "L2: Free"], [/^R2:\s*Свободен$/i, "R2: Free"],
    [/^L2:\s*(.+)$/i, "L2: $1"], [/^R2:\s*(.+)$/i, "R2: $1"], [/^Вкладки Pro:\s*(.+)$/i, "Pro tabs: $1"], [/^Экстренный стоп:\s*(.+)$/i, "Emergency stop: $1"], [/^Справка:\s*(.+)$/i, "Help: $1"], [/^Глобальные \(Win32\):\s*(.+)$/i, "Global (Win32): $1"],
    [/^Связь:\s*(.+)$/i, "Link: $1"], [/^Мост:\s*Активен$/i, "Bridge: Active"], [/^Мост:\s*Пауза$/i, "Bridge: Paused"], [/^Мост:\s*Ожидание$/i, "Bridge: Standby"], [/^Уступка:\s*(.+)$/i, "Yield: $1"],
    [/^Слой:\s*По умолчанию$/i, "Source: Default"], [/^Слой:\s*Ручной(.*)$/i, "Source: Manual$1"], [/^Слой:\s*Профиль игры(.*)$/i, "Source: Game Profile$1"], [/^Слой:\s*Мод DSX(.*)$/i, "Source: DSX Mod$1"], [/^Слой:\s*Телеметрия(.*)$/i, "Source: Telemetry$1"], [/^Слой:\s*(.+)$/i, "Source: $1"],
    [/^Батарея:\s*(.+)$/i, "Battery: $1"], [/^Режим:\s*Авто$/i, "Mode: Auto"], [/^Режим:\s*Шутер$/i, "Mode: FPS"], [/^Режим:\s*Гонки$/i, "Mode: Race"], [/^Режим:\s*Сюжет$/i, "Mode: Story"], [/^Режим:\s*Эко$/i, "Mode: Eco"],
    [/^Игр:\s*(\d+)$/i, "Games: $1"], [/^Процесс:\s*(.+)$/i, "Process: $1"], [/^Подключено:\s*(.+)$/i, "Connected: $1"], [/^Простой:\s*(.+)$/i, "Idle: $1"], [/^Катушки курков:\s*Активны$/i, "Trigger Coils: Active"],
    [/^Катушки курков:\s*Док-сон$/i, "Trigger Coils: Dock Sleep"], [/^Катушки курков:\s*(.+)$/i, "Trigger Coils: Disarmed"], [/^Эко-режим:\s*Активен$/i, "Eco-Throttle: Active"], [/^Эко-режим:\s*Обычный$/i, "Eco-Throttle: Normal"],
    [/^Автовыкл\.\s*BT:\s*Выкл$/i, "BT Auto-Off: Off"], [/^Автовыкл\.\s*BT:\s*(\d+)\s*мин$/i, "BT Auto-Off: $1 min"], [/^Дрейф\s+([0-9.]+)%\s*·\s*Ош\.\s+([0-9.]+)%\s*·\s*Отскок\s+(\d+)$/i, "Drift $1% · Err $2% · Snap $3"],
    [/^✓\s*Пройденные проверки\s*\((\d+)\)$/i, "✓ Passed checks ($1)"], [/^Рекомендация:\s*(.+)$/i, "Recommendation: $1"], [/^Активный мост\s*\((.+)\)$/i, "Active Bridge ($1)"], [/^Ожидание DualSense$/i, "Waiting for DualSense"],
    [/^Профиль:\s*(.+)$/i, "Profile: $1"], [/^Телеметрия:\s*(.+)$/i, "Telemetry: $1"], [/^Звук:\s*Вкл$/i, "Audio: On"], [/^Звук:\s*Выкл$/i, "Audio: Muted"], [/^Звук:\s*—$/i, "Audio: —"],
    [/^Микрофон:\s*Вкл$/i, "Mic: On"], [/^Микрофон:\s*Выкл$/i, "Mic: Muted"], [/^Микрофон:\s*—$/i, "Mic: —"], [/^Слот\s+(.+)$/i, "Slot $1"], [/^Стопор\s+(L2|R2):\s*(.+)$/i, "$1 Stop: $2"],
    [/^Лепесток\s+(L|R)$/i, "Paddle-$1"], [/^DSU\s*:(\d+)\s*активен$/i, "DSU :$1 Active"], [/^UDP\s*:(\d+)\s*активен$/i, "UDP :$1 Active"], [/^UDP\s*:(\d+)\s*·\s*Sticky$/i, "UDP :$1 · Sticky"], [/^UDP\s*выкл$/i, "UDP Disabled"],
    [/^DSX UDP TTL обновлён:\s*(\S+)\s*с\.$/i, "DSX UDP TTL updated: $1 s."], [/^(\d+(?:\.\d+)?)\s*с\s*\(CLI\)$/i, "$1 s (CLI)"], [/^⚠\s*Внимание\s*\((\d+)\)$/i, "⚠ Attention ($1)"],
    [/^Шумодав:\s*открыт$/i, "Gate: OPEN"], [/^Шумодав:\s*закрыт\s*\((.+)\)$/i, "Gate: Closed ($1)"], [/^Проверено в\s+(\d{2}:\d{2}:\d{2})$/i, "Checked at $1"],
    [/^([0-9–-]+)\s*ч\s*·\s*Рекомендуем$/i, "$1 h · Recommended"], [/^([0-9–-]+)\s*ч\s*·\s*Запасной$/i, "$1 h · Fallback"], [/^([0-9–-]+)\s*ч\s*·\s*Допустимо$/i, "$1 h · Acceptable"], [/^([0-9–-]+)\s*ч\s*·\s*Избегать$/i, "$1 h · Avoid"],
    [/^([0-9–-]+)\s*ч\s*·\s*С оговорками$/i, "$1 h · Tradeoff"], [/^S\/N:\s*<скрыто>$/i, "S/N: <redacted>"], [/^([0-9.]+)\s*Гц$/i, "$1 Hz"], [/^([0-9.]+)\s*\/\s*([0-9.]+)\s*\/\s*([0-9.]+)\s*мс$/i, "$1 / $2 / $3 ms"], [/^([0-9.]+)\s*мс$/i, "$1 ms"],
    [/^Mute \+ Options \(1\.5с\)$/i, "Mute + Options (1.5s)"], [/^D-Pad \/ Стик · (.+)$/i, "D-Pad / Stick · $1"],
  ];

  function translateTextToEn(raw) {
    if (typeof raw !== "string" || !raw) return raw;
    const lead = raw.match(/^\s*/)[0], trail = raw.match(/\s*$/)[0], core = raw.trim();
    if (!core) return raw;
    if (Object.prototype.hasOwnProperty.call(EN_EXACT, core)) return lead + EN_EXACT[core] + trail;
    for (let i = 0; i < EN_RX.length; i += 1) {
      if (EN_RX[i][0].test(core)) return lead + core.replace(EN_RX[i][0], EN_RX[i][1]) + trail;
    }
    return raw;
  }

  const origTextMap = new WeakMap(), origAttrMap = new WeakMap();
  let domObserver = null, rafPending = false, origDocTitle = "";

  function isSkippedEl(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (SKIP_TAGS.has(cur.tagName) || (cur.id && SKIP_IDS.has(cur.id)) || (cur.getAttribute && cur.getAttribute("data-no-i18n") === "1")) return true;
      cur = cur.parentNode;
    }
    return false;
  }

  function applyNodeLang(root, lang) {
    if (!root || typeof document === "undefined") return;
    if (typeof document.createTreeWalker === "function") {
      const tw = document.createTreeWalker(root, 4);
      let node = tw.nextNode();
      while (node) {
        if (!isSkippedEl(node.parentNode)) {
          if (lang === "en") {
            const curVal = node.nodeValue || "";
            if (hasCyrillic(curVal)) {
              origTextMap.set(node, curVal);
              const nextVal = translateTextToEn(curVal);
              if (nextVal !== curVal) node.nodeValue = nextVal;
            }
          } else if (origTextMap.has(node)) {
            const orig = origTextMap.get(node);
            if (node.nodeValue !== orig) node.nodeValue = orig;
            origTextMap.delete(node);
          }
        }
        node = tw.nextNode();
      }
    }
    const attrs = ["placeholder", "title", "aria-label"];
    const els = root.querySelectorAll ? root.querySelectorAll("[placeholder],[title],[aria-label]") : [];
    for (let i = 0; i < els.length; i += 1) {
      const el = els[i];
      if (isSkippedEl(el)) continue;
      let saved = origAttrMap.get(el);
      if (lang === "en") {
        attrs.forEach((a) => {
          const val = el.getAttribute(a);
          if (val && hasCyrillic(val)) {
            if (!saved) { saved = {}; origAttrMap.set(el, saved); }
            saved[a] = val;
            const tr = translateTextToEn(val);
            if (tr !== val) el.setAttribute(a, tr);
          }
        });
      } else if (saved) {
        Object.entries(saved).forEach(([a, orig]) => { if (el.getAttribute(a) !== orig) el.setAttribute(a, orig); });
        origAttrMap.delete(el);
      }
    }
  }

  function applyDomLanguage(lang) {
    if (typeof document === "undefined" || !document.documentElement) return;
    document.documentElement.setAttribute("data-lang", lang); document.documentElement.setAttribute("lang", lang);
    if (!origDocTitle && document.title) origDocTitle = document.title;
    if (lang === "en") document.title = translateTextToEn(origDocTitle || document.title);
    else if (origDocTitle) document.title = origDocTitle;
    if (document.body) applyNodeLang(document.body, lang);
    const btn = document.getElementById("dsb-lang-toggle");
    if (btn) {
      btn.textContent = lang === "en" ? "🌐 EN" : "🌐 RU"; btn.setAttribute("aria-pressed", String(lang === "en"));
      btn.setAttribute("aria-label", lang === "en" ? "Language: English — click to switch to Russian" : "Язык: Русский — нажмите для переключения на английский");
      btn.setAttribute("title", lang === "en" ? "Switch UI to Russian (RU)" : "Переключить интерфейс на английский (EN)");
    }
    const obsLang = document.getElementById("obs-b-lang");
    if (obsLang && obsLang.value !== lang) { obsLang.value = lang; obsLang.dispatchEvent(new Event("change", { bubbles: true })); }
  }

  function syncObserver() {
    if (domObserver) { domObserver.disconnect(); domObserver = null; }
    if (currentLang !== "en" || typeof MutationObserver !== "function" || !document.body) return;
    const pendingRoots = new Set();
    domObserver = new MutationObserver((records) => {
      if (currentLang !== "en") return;
      for (let i = 0; i < records.length; i += 1) {
        const r = records[i];
        if (r.type === "characterData" && r.target && r.target.nodeType === 3 && !isSkippedEl(r.target.parentNode)) {
          const cv = r.target.nodeValue || "";
          if (hasCyrillic(cv)) { origTextMap.set(r.target, cv); const nv = translateTextToEn(cv); if (nv !== cv) r.target.nodeValue = nv; }
        } else if (r.addedNodes && r.addedNodes.length) {
          for (let j = 0; j < r.addedNodes.length; j += 1) {
            const an = r.addedNodes[j];
            if (an.nodeType === 3 && !isSkippedEl(an.parentNode) && hasCyrillic(an.nodeValue || "")) {
              origTextMap.set(an, an.nodeValue); const nv = translateTextToEn(an.nodeValue); if (nv !== an.nodeValue) an.nodeValue = nv;
            } else if (an.nodeType === 1 && !isSkippedEl(an) && hasCyrillic(an.textContent || "")) pendingRoots.add(an);
          }
        }
      }
      if (!pendingRoots.size || rafPending) return;
      rafPending = true;
      const run = () => { rafPending = false; if (currentLang !== "en") { pendingRoots.clear(); return; } pendingRoots.forEach((n) => { if (n.isConnected !== false) applyNodeLang(n, "en"); }); pendingRoots.clear(); };
      if (typeof window.requestAnimationFrame === "function") window.requestAnimationFrame(run); else if (typeof setTimeout === "function") setTimeout(run, 16);
    });
    domObserver.observe(document.body, { childList: true, subtree: true, characterData: true });
  }
  function setLang(nextLang, persist = true) {
    if (!VALID_LANGS.has(nextLang)) return;
    currentLang = nextLang;
    if (persist) { try { window.localStorage.setItem(LS_LANG_KEY, nextLang); } catch (_e) { /* ignore */ } }
    applyDomLanguage(nextLang); syncObserver();
    if (typeof window.dispatchEvent === "function" && typeof CustomEvent === "function") window.dispatchEvent(new CustomEvent("dsb:lang-change", { detail: { lang: nextLang } }));
  }
  function mountLangToggle() {
    if (typeof document === "undefined" || !document.body) return;
    const host = (typeof document.getElementById === "function" && document.getElementById("easy-topbar-controls")) || (typeof document.querySelector === "function" && document.querySelector(".topbar"));
    if (!host || typeof document.createElement !== "function") return;
    let btn = document.getElementById("dsb-lang-toggle");
    if (!btn) {
      btn = document.createElement("button");
      Object.assign(btn, { id: "dsb-lang-toggle", type: "button", className: "easy-icon-btn dsb-lang-btn" });
      btn.setAttribute("data-no-i18n", "1"); btn.addEventListener("click", () => setLang(currentLang === "ru" ? "en" : "ru", true));
    }
    const themeBtn = document.getElementById("easy-theme-toggle");
    if (themeBtn && themeBtn.parentNode === host && typeof themeBtn.after === "function") themeBtn.after(btn);
    else if (btn.parentNode !== host && typeof host.append === "function") host.append(btn);
    applyDomLanguage(currentLang); syncObserver();
  }
  if (typeof document !== "undefined" && document.documentElement) {
    document.documentElement.setAttribute("data-lang", currentLang); document.documentElement.setAttribute("lang", currentLang);
    const bootUi = () => { mountLangToggle(); if (typeof setTimeout === "function") setTimeout(mountLangToggle, 50); };
    if (document.readyState === "loading" && typeof document.addEventListener === "function") document.addEventListener("DOMContentLoaded", bootUi); else bootUi();
  }
  if (typeof window.addEventListener === "function") {
    window.addEventListener("dsb:ui-mode-change", () => mountLangToggle());
    window.addEventListener("dsb:tab-change", () => { if (currentLang === "en" && document.body) applyNodeLang(document.body, "en"); });
  }
  window.DSB_I18N = { getLang: () => currentLang, setLang, t: (txt) => (currentLang === "en" ? translateTextToEn(String(txt || "")) : String(txt || "")), mountToggle: mountLangToggle, applyNow: () => applyDomLanguage(currentLang) };
  window.DSB_RU = {
    plRu, translateError, translateReason, translateDongleWarning, translateConflict, translateHealthAdvice, formatGrade, formatGradeBadge, decodeDualSenseSerial,
    formatProfileName, formatProfileDesc, formatPresetLabel, formatTrigMode, formatSource, formatVerdict, formatDoctorLevel,
    EASY_COUCH_CHORDS, EASY_HELP_ITEMS, PRO_TAB_TOOLTIPS, ERROR_CODE_RU, REASON_RU, DONGLE_WARN_RU,
  };
})();
