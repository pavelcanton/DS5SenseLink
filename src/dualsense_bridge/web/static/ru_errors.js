/* DS5SenseLink v0.8.4 — RU/EN i18n Engine, Russian Microcopy, Error Translator & Formatters (Strict CSP) */
"use strict";

(function () {
  const LS_LANG_KEY = "dsb_lang";
  const VALID_LANGS = new Set(["ru", "en"]);
  const SKIP_TAGS = new Set(["SCRIPT", "STYLE", "CODE", "NOSCRIPT"]);
  const SKIP_IDS = new Set(["dsb-lang-toggle", "app-version-chip", "wire-hex", "bt-tlv-hex"]);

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
    [/csrf/i, ERROR_CODE_RU.CSRF_INVALID], [/builtin.*protect|cannot delete.*builtin/i, ERROR_CODE_RU.PROFILE_BUILTIN_PROTECTED],
    [/already exists|duplicate.*profile/i, ERROR_CODE_RU.PROFILE_ALREADY_EXISTS], [/already installed/i, ERROR_CODE_RU.MOD_ALREADY_INSTALLED],
    [/manual install/i, ERROR_CODE_RU.MANUAL_INSTALL_REQUIRED], [/anti-?cheat/i, "Архив ZIP заблокирован: содержит защищённый каталог или файл античита (EasyAntiCheat / BattlEye)."],
    [/program files|protected.*dir|protected.*path|system.*dir|appdata/i, ERROR_CODE_RU.PROTECTED_PROGRAM_FILES], [/port\s*3240|rudesktop/i, ERROR_CODE_RU.PORT_FORBIDDEN],
    [/empty 0-byte/i, "Скачанный файл пуст (0 байт) — проверьте соединение и повторите попытку."], [/missing sha-?256|unverified.*github zip/i, "Релиз GitHub не содержит проверочную SHA-256 подпись — автоустановка заблокирована для безопасности."],
    [/sha-?256|checksum|digest/i, ERROR_CODE_RU.SHA256_MISMATCH], [/zip-?slip|symlink|invalid zip|bad zip/i, ERROR_CODE_RU.INVALID_ZIP],
    [/not staged|no staged/i, ERROR_CODE_RU.MOD_NOT_STAGED], [/unavailable in mock/i, ERROR_CODE_RU.HARDWARE_REQUIRED],
    [/only active in --mock|only available in mock|mock.*only/i, ERROR_CODE_RU.MOCK_ONLY], [/real hardware|hardware.*connected|mock transport/i, ERROR_CODE_RU.MOCK_MODE_CONFLICT],
    [/unsafe url|non-allowlisted|must target api\.github\.com/i, ERROR_CODE_RU.UNSAFE_URL], [/scan directory not found/i, ERROR_CODE_RU.SCAN_DIR_NOT_FOUND],
    [/game not found/i, ERROR_CODE_RU.GAME_NOT_FOUND], [/unsupported media/i, ERROR_CODE_RU.UNSUPPORTED_MEDIA_TYPE],
    [/too large|exceeds maximum/i, ERROR_CODE_RU.PAYLOAD_TOO_LARGE], [/steam_app_id/i, ERROR_CODE_RU.UNKNOWN_STEAM_APP_ID],
    [/failed to fetch|networkerror|load failed/i, "Нет связи с локальным сервером DS5SenseLink — проверьте, что программа запущена."], [/unexpected non-json|invalid json/i, "Сервер вернул неожиданный ответ. Обновите страницу."],
    [/rate.?limit|too many requests/i, ERROR_CODE_RU.RATE_LIMITED],
  ];
  const GRADE_RU = { insufficient_data: "Недостаточно данных (< 50 кадров)", excellent: "Отлично", good: "Хорошо", warn: "Есть замечания", degraded: "Требует внимания", fair: "Удовлетворительно", poor: "Требует внимания" };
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
  const PRESET_RU = { off: "Выкл", fps_hair_trigger: "Короткий спуск (FPS)", heavy_rifle: "Тяжёлая винтовка", smg_burst: "Очередь ПП", bow_draw: "Натяжение лука", racing_brake: "Педаль тормоза", racing_abs: "Вибрация ABS", horse_gallop: "Галоп", returnal_dual_stage: "Двойной спуск (Returnal)" };
  const TRIG_MODE_RU = { off: "выкл", feedback: "упор", weapon: "спуск", vibration: "вибрация", bow: "лук", galloping: "галоп", machine: "пулемёт" };
  const SOURCE_RU = { DEFAULT: "По умолчанию", MANUAL_LAB: "Ручной", GAME_PROFILE: "Профиль игры", MOD_UDP: "Мод DSX", TELEMETRY: "Телеметрия", AUDIO_TRIGGER: "Звук→курки" };
  const VERDICT_RU = { recommended: "Рекомендуем", fallback: "Запасной", acceptable: "Допустимо", avoid: "Избегать", tradeoff: "С оговорками" };
  const LEVEL_RU = { ok: "ОК", info: "ИНФО", warn: "ВНИМАНИЕ", error: "ОШИБКА" };
  const PRESET_EN = { off: "Off", fps_hair_trigger: "Hair Trigger (FPS)", heavy_rifle: "Heavy Rifle", smg_burst: "SMG Burst", bow_draw: "Bow Draw", racing_brake: "Brake Pedal", racing_abs: "ABS Pulse", horse_gallop: "Gallop", returnal_dual_stage: "Dual-Stage (Returnal)" };
  const SOURCE_EN = { DEFAULT: "Default", MANUAL_LAB: "Manual", GAME_PROFILE: "Game Profile", MOD_UDP: "DSX Mod", TELEMETRY: "Telemetry", AUDIO_TRIGGER: "Audio→Triggers" };
  const hasCyrillic = (str) => /[А-Яа-яЁё]/.test(String(str || ""));
  const own = (obj, k) => (obj && Object.prototype.hasOwnProperty.call(obj, k) ? obj[k] : undefined);
  const formatProfileName = (p) => {
    const id = typeof p === "string" ? p : String((p && p.id) || "");
    const raw = typeof p === "object" && p && p.name ? String(p.name) : id;
    const hit = own(PROFILE_RU, id);
    if (currentLang === "en") return hit ? translateTextToEn(hit[0]) : translateTextToEn(raw);
    return hit && !hasCyrillic(raw) ? hit[0] : raw;
  };
  const formatProfileDesc = (p) => {
    const id = String((p && p.id) || ""), raw = String((p && p.description) || "");
    const hit = own(PROFILE_RU, id);
    if (currentLang === "en") return !hasCyrillic(raw) && raw ? raw : (hit ? translateTextToEn(hit[1]) : translateTextToEn(raw));
    return hit && !hasCyrillic(raw) ? hit[1] : raw;
  };
  const formatPresetLabel = (key, mode) => (currentLang === "en" ? `${own(PRESET_EN, key) || key} (${mode || ""})` : `${own(PRESET_RU, key) || key} (${own(TRIG_MODE_RU, mode) || mode || ""})`);
  const formatTrigMode = (mode) => {
    const k = String(mode || "").toLowerCase();
    return currentLang === "en" ? (k || String(mode || "")) : (own(TRIG_MODE_RU, k) || String(mode || ""));
  };
  const formatSource = (src) => {
    const k = String(src || "").toUpperCase();
    return currentLang === "en" ? (own(SOURCE_EN, k) || String(src || "")) : (own(SOURCE_RU, k) || String(src || ""));
  };
  const formatVerdict = (v) => {
    const k = String(v || "").toLowerCase();
    return currentLang === "en" ? (k ? k[0].toUpperCase() + k.slice(1) : "") : (own(VERDICT_RU, k) || k.toUpperCase());
  };
  const formatDoctorLevel = (lvl) => {
    const k = String(lvl || "").toLowerCase();
    return currentLang === "en" ? k.toUpperCase() : (own(LEVEL_RU, k) || k.toUpperCase());
  };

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
    const raw = typeof errOrMsg === "string" ? errOrMsg.trim() : String((errOrMsg && errOrMsg.message) || errOrMsg || "").trim();
    if (currentLang === "en") {
      if (!raw) return code ? `Error: ${code}` : "An unknown error occurred. Please try again.";
      const hm = raw.match(/^HTTP\s+(\d{3})\b/i);
      if (hm) { const s = Number(hm[1]); return s === 400 ? "Bad request (HTTP 400). Check your input." : s === 403 ? "Security token expired (HTTP 403). Reload the page." : s === 404 ? "Requested item or route not found (HTTP 404)." : s === 409 ? "State conflict (HTTP 409). Refresh and try again." : s >= 500 ? `Internal local server error (HTTP ${s}).` : `Request failed: ${raw.slice(0, 140)}`; }
      return hasCyrillic(raw) ? translateTextToEn(raw) : (/^(?:Request failed|Error|Bad request|Security token|Requested item|State conflict|Internal local)/i.test(raw) ? raw : `Request failed: ${raw.slice(0, 140)}`);
    }
    const codeHit = code ? own(ERROR_CODE_RU, code) : undefined;
    if (codeHit && !GENERIC_ERROR_CODES.has(code)) return codeHit;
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
    "DS5SenseLink — Адаптер DualSense для ПК, хаб модов и живая хаптика": "DS5SenseLink — DualSense PC Adapter, Mod Hub & Live Haptics", "Перейти к основному содержимому": "Skip to main content", "USB-C и BT · Авто-уступка · Хаптика и моды": "USB-C & BT · Auto-Yield · Haptics & Mods", "⚡ Простой": "⚡ Simple", "🛠️ Pro": "🛠️ Pro", "❓ Помощь": "❓ Help", "ПК готов ✓": "PC Ready ✓", "⚠ Внимание": "⚠ Attention",
    "Контроллер и связь": "Controller & Link", "Курки и запись": "Trigger Lab", "Аудио-хаптика": "Audio Haptics", "Телеметрия гонок": "Racing Telemetry", "Игры и профили": "Games & Profiles", "Каталог модов": "Mod Hub", "DSX UDP 6969": "DSX UDP 6969", "Гайд покупки": "Hardware Guide", "Диагностика ПК": "System Doctor", "Ваш DualSense": "Your DualSense", "Ощущения и автоматика": "Feel & Automation",
    "Демо-режим (без геймпада)": "Demo Mode (No Controller)", "Не подключён": "Disconnected", "Автоподстройка под игры": "Auto-Adapt to Games", "Сама включает нужный режим и вибрацию при запуске игры": "Automatically switches feel & haptics when a game launches", "Запуск с Windows": "Start with Windows", "Тихо запускается в трее вместе с ПК": "Starts quietly in the system tray with Windows", "Авто": "Auto",
    "Сам подбирает под игру": "Adapts to each game", "Шутер": "FPS", "Чёткий спуск R2 + прицел L2": "Crisp R2 trigger + L2 aim wall", "Гонки": "Race", "Педаль тормоза L2 + газ R2": "L2 brake pedal + R2 throttle", "Сюжет": "Story", "Мягкий отклик + вибрация": "Smooth resistance + haptics", "Эко": "Eco", "Тише и бережёт заряд": "Quieter & saves battery", "Сила курков": "Trigger Strength", "Сила вибрации": "Haptics Strength",
    "Насколько тугими будут L2 и R2": "How firm L2 and R2 triggers feel", "Общая интенсивность отдачи в руках": "Overall tactile feedback intensity", "⚡ Тест в руках": "⚡ Feel Test", "🛋️ Управление с дивана (выкл)": "🛋️ Couch Mode (OFF)", "🛋️ Управление с дивана (вкл)": "🛋️ Couch Mode (ON)", "⚡ Полигон ощущений — проверить эффекты в руках (6с)": "⚡ Feel Playground — test effects live (6s)", "🔫 Курок": "🔫 Trigger", "🏹 Лук": "🏹 Bow",
    "🏎️ ABS": "🏎️ ABS", "🌧️ Дождь": "🌧️ Rain", "⏹ Стоп": "⏹ Stop", "Поделиться настройками курков:": "Share trigger settings:", "📋 Скопировать код": "📋 Copy Code", "📥 Вставить код": "📥 Paste Code", "Короткий код хранит настройки L2/R2 — отправьте другу или вставьте чужой": "Short code stores L2/R2 feel — share with friends or paste theirs", "L2 (Прицел / Тормоз)": "L2 (Aim / Brake)", "R2 (Спуск / Газ)": "R2 (Trigger / Throttle)",
    "Свободен": "Idle", "Демо-режим (без геймпада) — проверка схемы и курков": "Demo Mode (no pad) — preview diagram & triggers", "Демо L2": "Demo L2", "Демо R2": "Demo R2", "Нажать ✕ / R1": "Press ✕ / R1", "Выйти из демо": "Exit Demo", "🧪 Попробовать без геймпада (Демо)": "🧪 Try without Controller (Demo)", "Беспроводной адаптер (DS5Dongle)": "Wireless Adapter (DS5Dongle)", "Не обнаружен": "Not detected",
    "🔄 Проверить адаптер": "🔄 Probe Adapter", "Мои игры и DualSense-моды": "My Games & DualSense Mods", "↻ Найти игры": "↻ Scan Games", "+ Своя игра": "+ Add Game", "📁 Папки игр": "📁 Folders", "Мост сам находит установленные игры, подбирает режим курков и показывает проверенные моды с подробным описанием и откатом в 1 клик.": "Automatically finds installed games, tunes trigger feel, and manages verified mods with 1-click rollback.",
    "Поиск по играм и лаунчерам...": "Search games & launchers...", "Все": "All", "Есть моды": "Has Mods", "Установлены": "Installed", "Родной USB": "Native USB", "Свои": "Custom", "📦 Установка архива с NexusMods (.zip)": "📦 Install NexusMods Archive (.zip)",
    "Перетащите скачанный .zip с NexusMods сюда или выберите файл — нужный мод определится сам.": "Drop a downloaded NexusMods .zip here or pick a file — the matching mod is auto-detected.", "Авто-определение по имени файла (*-<ID>-*.zip)": "Auto-detect from filename (*-<ID>-*.zip)", "❓ Простая справка DS5SenseLink": "❓ DS5SenseLink Quick Help", "🌓 Тема: Авто (ОС)": "🌓 Theme: Auto (OS)", "Скрыть справку": "Close Help",
    "Проверка ПК и конфликтов": "PC & Conflict Diagnostics", "↻ Перепроверить": "↻ Re-check", "Скрыть": "Close", "Подтверждение": "Confirmation", "Отмена": "Cancel", "Подтвердить": "Confirm", "Удалить": "Delete", "Сбросить": "Reset", "Откатить": "Rollback", "Интерактивный DualSense": "Interactive DualSense", "🩺 Тест геймпада": "🩺 Health Lab", "Двойное подключение (USB-C / Bluetooth)": "Dual Connection (USB-C / Bluetooth)",
    "Подсветка, вибрация и симулятор Mock": "Lightbar, Rumble & Mock Simulator", "Сбросить ручной слой": "Clear Manual Layer", "Применить на контроллер": "Apply to Controller", "Стоп вибрации": "Stop Rumble", "Левый мотор (60 Гц, тяжёлый)": "Left Motor (60 Hz Heavy)", "Правый мотор (160 Гц, лёгкий)": "Right Motor (160 Hz Light)", "Индикаторы игрока (LED 0..31)": "Player LEDs (5-bit 0..31)",
    "Сохранять аудио-хаптику (flag0 0x03 + flag2 0x04)": "Preserve Audio-Haptics (flag0 0x03 + flag2 0x04)", "Симулятор входов (Mock)": "Input Simulator (Mock)", "Авто-детект игр": "Auto Game Detection", "Принудительно отключить авто-уступку": "Force Override Auto-Yield", "Пульт кнопки Mute и DualSense Edge (0x0DF2)": "Mute Button Deck & DualSense Edge (0x0DF2)", "Обычный DualSense": "Standard DualSense",
    "Системная громкость (Core Audio)": "Windows Master Volume (Core Audio)", "Микрофон вкл/выкл": "Mic Mute", "Звук вкл/выкл": "Master Mute", "Громк. −5%": "Vol -5%", "Громк. +5%": "Vol +5%", "Сохранить пульт": "Save Deck", "Энергосбережение и динамическая подсветка": "Eco-Battery Guardian & Dynamic Lightbar", "Динамический Lightbar": "Dynamic Lightbar", "Снимать нагрузку курков при простое": "Idle Trigger Disarm",
    "Таймаут простоя (10..7200 с)": "Idle Disarm Timeout (10..7200 s)", "Авто-экономия батареи (BT)": "Auto Eco-Throttle (BT)", "Порог батареи Eco (%)": "Eco Battery Threshold (%)", "Индикатор заряда на 5 LED (опц.)": "5-LED Battery Fuel Bar (Opt-in)", "Вибро-пульс при разряде ≤15%": "Low-Battery Tactile Pulse (≤15%)", "Автоотключение BT (0 = Выкл, 5..180 мин)": "Auto BT Disconnect (0 = Off, 5..180 min)",
    "Сохранить эко-настройки": "Save Eco", "Отключить Bluetooth (без отвязки)": "Disconnect Bluetooth (Keep Pairing)", "Режим подсветки": "Lightbar Mode", "Яркость (0.1..1.0)": "Brightness (0.1..1.0)", "Макс. частота BT (1..10 Гц)": "BT Max Rate (1..10 Hz)", "Применить подсветку": "Apply Lightbar", "Мульти-контроллеры (P1–P4)": "Multi-Controller Hub (P1–P4)", "Обновить слоты": "Scan Slots", "Применить профиль": "Apply Profile",
    "Лаборатория курков (Nielk1 + защита опкодов)": "Trigger Lab (Nielk1 + Opcode Firewall)", "Правый (R2)": "Right (R2)", "Левый (L2)": "Left (L2)", "Сравнение двух пресетов (A/B)": "A/B Split Comparator", "DSB1/DSB2: Обмен кодами курков и профилей": "DSB1/DSB2: Shareable Trigger & Profile Recipes", "Применить A/B (L2/R2)": "Apply A/B (L2/R2)", "Поменять A↔B": "Swap A↔B", "Экспорт DSB1:/DSB2:": "Export DSB1:/DSB2:",
    "Копировать": "Copy", "Проверить код": "Verify Code", "Применить рецепт": "Apply Recipe", "Импортировать в профиль": "Import as Profile", "Сохранить текущие курки": "Save Current Lab", "Запись и воспроизведение сессии курков": "Trigger Session Recorder & Playback", "Аппаратный микшер DualSense и Тест каналов": "DualSense Hardware Mixer & Channel Test", "Громкость динамика (0..255)": "Speaker Volume (0..255)",
    "Громкость наушников (0..127)": "Headphone Volume (0..127)", "Усиление микрофона (0..64)": "Mic Gain (0..64)", "Маршрутизация аудио 1 (0..255)": "Audio Routing 1 (0..255)", "Маршрутизация аудио 2 (0..255)": "Audio Routing 2 (0..255)", "Яркость LED": "LED Brightness", "Ослабление моторов (0..255)": "Motor Power Reduction (0..255)", "Применить микшер": "Apply Mixer",
    "Изолированный тест каналов (VCM и USB-динамик)": "Isolated Channel Test (VCM & USB Speaker)", "VCM оба": "VCM Both", "USB-динамик L [только USB]": "USB Speaker L [USB-only]", "USB-динамик R [только USB]": "USB Speaker R [USB-only]", "Фильтр микрофона без щелчков (Mic DSP)": "Click-Proof Mic DSP", "Канал вывода": "Output Sink", "Захват процесса (Win11) и режим DSP T2": "Process Loopback (Win11) & DSP T2",
    "Обновить список": "Refresh List", "Применить источник": "Apply Source", "Сохранить DSP T2": "Save DSP T2", "Микро-щелчки курков VCM": "VCM Trigger Micro-Detents", "Сохранить щелчки": "Save Detents", "Индикатор переключения и обороты": "Shift-Light & RPM", "Расширения телеметрии: ралли и грузовики": "Sim Telemetry Extensions: Rally & Truck Sims",
    "Сервер гироскопа CemuHook / DSU UDP (:26760)": "CemuHook / DSU Motion UDP Server (:26760)", "Запустить сервер DSU": "Start DSU Server", "Остановить": "Stop", "Остановлен": "Stopped", "Порт UDP": "UDP Port", "Активных клиентов": "Active Clients", "Отправлено пак.": "Packets Sent", "Отброшено (ошибка CRC)": "Dropped (Bad CRC)", "Активировать": "Activate", "Клонировать": "Clone", "Активен": "Active", "Встроенный": "Built-in",
    "Изменён": "Modified", "Свой": "Custom", "Родной DualSense (USB)": "Native DualSense (USB)", "Прямой HID-мод": "Direct-HID Mod", "Гироскоп DSU": "DSU Motion", "Автопрофиль": "Auto-Profile", "Проверен": "Verified", "Сообщество": "Community", "Официальный NexusMods": "Nexus Compliant", "Релиз GitHub ↗": "GitHub Release ↗", "Открыть NexusMods ↗": "Open NexusMods ↗", "Запрос статуса (Тип 11)": "Ping Status (Type 11)",
    "Сброс (Тип 7)": "Reset (Type 7)", "Диагностика среды Windows (только чтение)": "Windows Environment Doctor (Read-Only)", "Обновить диагностику": "Re-run Diagnostics", "📦 Скачать пакет диагностики": "📦 Download Support Bundle", "📋 Отчёт (MD)": "📋 Report (MD)", "⬇ JSON": "⬇ JSON", "ВНИМАНИЕ": "WARN", "ИНФО": "INFO", "ОК": "OK", "ОШИБКА": "ERROR",
    "Лаборатория здоровья геймпада и Zero-PII паспорт": "Controller Health Lab & Zero-PII Passport", "Частота опроса": "Polling Hz", "Потери пакетов %": "RF/USB Drops %", "Джиттер ОС p95": "OS Jitter p95", "Калибровка IMU 0x05": "IMU Calib 0x05", "Активна (0x05)": "Active (0x05)", "Стандартная": "Fallback", "IMU 0x05: Активна": "IMU 0x05: Active", "IMU 0x05: Стандарт": "IMU 0x05: Fallback",
    "Левый стик (дрейф / круг / отскок)": "Left Stick (Drift / Circ / Snap)", "Правый стик (дрейф / круг / отскок)": "Right Stick (Drift / Circ / Snap)", "Безопасный тест курков и моторов (только 0x05 / 0x21)": "Safe Actuator Bench (Official 0x05 / 0x21 + Rumble)", "Выкл (0x05)": "Off (0x05)", "L2 Мягко (0x21)": "L2 Soft (0x21)", "R2 Мягко (0x21)": "R2 Soft (0x21)", "Оба средне": "Both Med", "Вибро L": "Rumble L",
    "Вибро R": "Rumble R", "Сбросить замеры": "Reset Lab", "Zero-PII паспорт здоровья (безопасно для отчётов и багрепортов)": "Zero-PII Health Passport (Safe for Reports)", "Показать паспорт": "Show Passport", "Копировать Markdown": "Copy Markdown", "Скачать JSON": "Download JSON", "Сбросить данные замеров?": "Reset Health Lab Data?", "Недостаточно данных (< 50 кадров)": "Insufficient data (< 50 frames)", "Отлично": "Excellent",
    "Хорошо": "Good", "Есть замечания": "Warn", "Требует внимания": "Needs Attention", "Удовлетворительно": "Fair", "Сбор данных": "Sampling", "Рекомендуем": "Recommended", "Запасной": "Fallback", "Допустимо": "Acceptable", "Избегать": "Avoid", "С оговорками": "Tradeoff", "Сбалансированный (по умолчанию)": "Default Balanced", "Шутер (тактическая винтовка)": "FPS Tactical Rifle", "Гонки (тормоз и ABS)": "Racing Brake & ABS",
    "Лук и приключения": "Bow & Adventure", "Cyberpunk 2077 (автопрофиль)": "Cyberpunk 2077 (Auto-Profile)", "Marvel's Spider-Man (автопрофиль)": "Marvel's Spider-Man (Auto-Profile)", "The Last of Us / Стелс-экшен": "The Last of Us / Stealth Action", "RDR2 (револьвер и лук)": "RDR2 Western Revolver & Bow", "GTA V / GTA VI (экшен и вождение)": "GTA V / GTA VI Action & Driving",
    "Хоррор (SH2 / Alan Wake 2 / Dead Space)": "Survival Horror (SH2 / Alan Wake 2 / Dead Space)", "Экшен-RPG (GoW / Ведьмак / FFXVI / Expedition 33)": "Action RPG (GoW / Witcher / FFXVI / Expedition 33)", "Souls и тяжёлый ближний бой (Elden Ring / Wukong)": "Souls & Heavy Melee (Elden Ring / Wukong)", "Выйти из Mock-симулятора": "Exit Mock Simulator",
    "Активен Mock-симулятор (без физического DualSense)": "Mock Simulator active (no physical DualSense)", "Открыть оверлей OBS (/overlay) ↗": "Open OBS Overlay (/overlay) ↗", "Открыть HUD ↗": "Open HUD ↗", "📋 Копировать URL для OBS": "📋 Copy OBS URL", "Макет": "Layout", "Тема": "Theme", "Размытие": "Blur", "Прозрачность": "Opacity", "Масштаб": "Scale", "Скрывать оффлайн": "Hide Offline", "Язык HUD": "HUD Language",
    "TX пакетов": "TX Packets", "Гироскоп": "Gyroscope", "Активная игра": "Active Game", "Последний HID-пакет (HEX):": "Latest HID Packet (HEX):", "Оборудование / Прошивка / MAC:": "Hardware / Firmware / MAC:", "Активный мост": "Active Bridge", "Режим связи (Mock тест)": "Connection Mode (Mock Test)", "Mock (профили без авто-уступки)": "Mock (Profiles without Yield)",
    "USB-C / DS5Dongle (авто-уступка)": "USB-C / DS5Dongle (Auto-Yield)", "Bluetooth (Автопрофиль + BT 0x32)": "Bluetooth (Auto-Profile + BT 0x32)", "Цвет Lightbar (RGB)": "Lightbar Color (RGB)", "Индикатор Mute LED": "Mute LED Indicator", "Выкл (0x00)": "Off (0x00)", "Горит (0x01)": "On (0x01)", "Пульсация (0x02)": "Pulse (0x02)", "Сим. левого стика X": "Sim. Left Stick X", "Сим. левого стика Y": "Sim. Left Stick Y",
    "Нет действия": "No Action", "Отключить / включить микрофон": "Toggle Mic Mute", "Отключить / включить звук": "Toggle Master Mute", "Следующий профиль": "Cycle Profile", "Живая хаптика вкл/выкл": "Toggle Live Haptics", "Включить пульт кнопки Mute и Edge (Opt-in)": "Enable Mute Button & Edge Deck (Opt-in)", "Короткое нажатие Mute": "Mute Short Press", "Долгое нажатие Mute": "Mute Long Press",
    "Edge: левый лепесток": "Edge Left Paddle", "Edge: правый лепесток": "Edge Right Paddle", "Синхронизация Mute LED": "Sync Mute LED", "Edge: Fn + D-Pad ↑/↓ громкость": "Edge: Fn + D-Pad ↑/↓ Volume", "Core Audio COM · без SendInput": "Core Audio COM · Zero-SendInput", "BT ≤10 Гц · без отвязки": "BT ≤10 Hz · Zero-Unpair", "Статический": "Static", "Индикатор батареи": "Battery Indicator", "Пульсация зарядки": "Charging Pulse",
    "Аудио-реактивный": "Audio-Reactive", "До 4 DualSense": "Up to 4 DualSense", "Профиль слота ": "Slot Profile ", "0xFC–0xFE заблокированы": "0xFC–0xFE Blocked", "Сторона триггера": "Trigger Side", "Пресет": "Preset", "— выбрать пресет —": "— select preset —", "Режим / Опкод": "Mode / Opcode", "0x05 Выкл": "0x05 Off", "0x21 Упор (офиц.)": "0x21 Feedback (official)", "0x25 Спуск (офиц.)": "0x25 Weapon (official)",
    "0x26 Вибрация (офиц.)": "0x26 Vibration (official)", "0x22 Лук (расшир.)": "0x22 Bow (extended)", "0x23 Галоп (расшир.)": "0x23 Galloping (extended)", "0x27 Пулемёт (расшир.)": "0x27 Machine (extended)", "Позиция старта (0..9)": "Start Position (0..9)", "Конечная позиция (0..9)": "End Position (0..9)", "Сила (0..8)": "Strength (0..8)", "Частота, Гц (0..255)": "Frequency, Hz (0..255)",
    "Срыв тетивы (Лук, 1..8)": "Snap Force (Bow, 1..8)", "1-й такт (Галоп, 0..6)": "First Foot (Galloping, 0..6)", "2-й такт (Галоп, 1..7)": "Second Foot (Galloping, 1..7)", "Амплитуда A (Пулемёт, 0..7)": "Amp A (Machine, 0..7)", "Амплитуда B (Пулемёт, 0..7)": "Amp B (Machine, 0..7)", "Период (Пулемёт, 0..255)": "Period (Machine, 0..255)", "Кривая из 10 зон (опц., 10 чисел 0..8)": "10-Zone Curve (opt., 10 numbers 0..8)",
    "Применить триггер": "Apply Trigger", "Отключить оба (0x05)": "Turn Off Both (0x05)", "Кривая сопротивления (10 зон) и Рекордер": "Force Curve (10 Zones) & Recorder", "Готов": "Ready", "● Запись": "● Record", "■ Стоп": "■ Stop", "▶ Воспроизвести": "▶ Replay", "Экспорт JSON": "Export JSON", "Импорт JSON": "Import JSON", "Интерактивный 10-зонный редактор триггера": "Interactive 10-Zone Trigger Painter", "Сторона": "Side",
    "Режим зон": "Zone Mode", "0x21 Упор (10 зон)": "0x21 Feedback (10 Zones)", "0x26 Вибрация (10 зон)": "0x26 Vibration (10 Zones)", "↶ Отмена": "↶ Undo", "↷ Повтор": "↷ Redo", "Стена": "Wall", "Курок FPS": "FPS Trigger", "S-кривая": "S-Curve", "Рампа (0..8)": "Ramp (0..8)", "Очистить (0)": "Clear (0)", "Применить 10 зон": "Apply 10 Zones", "A/B Сравнение (L2 vs R2) и Обмен DSB1:": "A/B Compare (L2 vs R2) & DSB1/DSB2 Share",
    "Пресет A → L2": "Preset A → L2", "Пресет B → R2": "Preset B → R2", "Источник экспорта": "Export Source", "Текущие курки": "Current Triggers", "Сохранить как ID (опц.)": "Save as ID (opt.)", "Имя при сохранении (опц.)": "Save Name (opt.)", "Живой поток аудио-хаптики (USB 4-кан. WASAPI и BT 0x32)": "Live Audio-to-Haptics Stream (USB 4-ch WASAPI & BT 0x32)", "Авто (USB 4-кан. / BT 0x32 / Mock)": "Auto (USB 4-ch / BT 0x32 / Mock)",
    "USB 4-кан. WASAPI (только родной 4+ кан.)": "USB 4-ch WASAPI (Native 4+ ch only)", "Кроссовер ФНЧ (Гц)": "LPF Crossover (Hz)", "Усиление хаптики": "Haptics Gain", "▶ Запустить Live поток": "▶ Start Live Stream", "■ Остановить поток": "■ Stop Stream", "Сохранить кроссовер": "Save Crossover", "Импульс 4-ch + BT TLV": "Test Burst 4-ch + BT TLV", "VCM левый RMS": "VCM Left RMS", "VCM правый RMS": "VCM Right RMS",
    "Кадров Live": "Live Frames", "BT 0x32 пак.": "BT 0x32 Pkts", "Импульс RMS L/R": "Burst RMS L/R", "Захват звука": "Loopback", "Захват процесса": "Process Loopback", "Системный звук": "System Loopback", "Шумодав: закрыт": "Gate: Closed", "HPF срез (Гц)": "HPF Cutoff (Hz)", "Порог открытия (дБFS)": "Open Threshold (dBFS)", "Порог закрытия (дБFS)": "Close Threshold (dBFS)", "Мягкое усиление (дБ)": "Soft-Clip Boost (dB)",
    "Тест: Речь + 45 Гц гул": "Test: Speech + 45 Hz Hum", "Тест: Тихий фон": "Test: Quiet Noise", "Вход RMS": "Input RMS", "Выход RMS": "Output RMS", "Усиление гейта": "Gate Gain", "Пик": "Peak", "Высокая (0x00)": "High (0x00)", "Средняя (0x01)": "Medium (0x01)", "Низкая (0x02)": "Low (0x02)", "Наушники (0x08)": "Headphones (0x08)", "Динамик+Наушники (0x28)": "Speaker+Headphones (0x28)", "Динамик (0x38)": "Speaker (0x38)",
    "Источник захвата процесса": "Process Loopback Source", "Вся система (системный звук)": "Whole System (System Loopback)", "Режим обработки аудио-хаптики": "Audio-Haptics DSP Mode", "Стандартный ФНЧ": "Standard LPF", "T2: Удары + подавление диалогов (Win10/11)": "T2: Transients + Center-Duck (Win10/11)", "Подавление диалогов (Center-Duck)": "Center-Duck (Dialogue Suppression)",
    "Акцент ударов (Transient Boost)": "Transient Boost (Impact Punch)", "T2: Удары и подавление диалогов": "T2: Transients & Center-Duck DSP", "Точки щелчка (16..245)": "Detent Points (16..245)", "Сила импульса": "Pulse Strength", "Частота импульса (Гц)": "Pulse Frequency (Hz)", "Щелчок при отпускании": "Fire on Release", "Щелчков L2": "L2 Clicks", "Щелчков R2": "R2 Clicks",
    "Приёмники телеметрии (Forza / F1 / AC / AC EVO / BeamNG)": "Racing Telemetry Listeners (Forza / F1 / AC / AC EVO / BeamNG)", "▶ Запустить приёмники": "▶ Start Listeners", "■ Остановить и отпустить триггеры": "■ Stop & Release Triggers", "Источник": "Source", "Скорость": "Speed", "Обороты / Пер.": "RPM / Gear", "Тахометр (RPM)": "Tachometer (RPM)", "Давление тормоза (L2)": "Brake Pressure (L2)",
    "Симулятор телеметрии (тест триггеров без запуска игры)": "Telemetry Simulator (Test Without Game)", "Симулятор": "Simulator", "Скорость (км/ч)": "Speed (km/h)", "Тормоз (0..1)": "Brake (0..1)", "ABS активен (L2 вибр.)": "ABS Active (L2 Pulse)", "TC / Пробуксовка (R2)": "TC / Wheelspin (R2)", "Ручник (голубая подсветка)": "Handbrake (Cyan Lightbar)", "Отправить кадр телеметрии": "Send Telemetry Frame",
    "Пауза гонки (IsRaceOn=0, авто-сброс)": "Pause Race (IsRaceOn=0, Auto-Reset)", "Калиброванный гироскоп (Pitch / Yaw / Roll)": "Calibrated Gyro (Pitch / Yaw / Roll)", "Калиброванный акселерометр (X / Y / Z)": "Calibrated Accel (X / Y / Z)", "Сканер установленных игр (Read-Only: 9 лаунчеров + папки)": "Installed Games Scanner (Read-Only: 9 Launchers + Folders)", "Найти установленные игры": "Scan Installed Games",
    "Профили контроллера": "Controller Profiles", "⬇ Бэкап": "⬇ Backup", "⬆ Импорт": "⬆ Import", "База: встроенная": "Catalog: Built-in", "↻ Обновить с GitHub": "↻ Sync from GitHub", "Поиск игры / .exe": "Search Game / .exe", "Режим": "Mode", "Все режимы": "All Modes", "+ Добавить свою игру (.exe)": "+ Add Custom Game (.exe)", "Название игры": "Game Title", "EXE-файлы (через запятую)": "EXE Names (comma-separated)",
    "Режим моста": "Bridge Mode", "Профиль триггеров": "Trigger Profile", "Примечание (опц.)": "Notes (opt.)", "Сохранить свою игру": "Save Custom Game", "🎯 Выбрать из запущенных": "🎯 Pick Running App", "Каталог модов и прошивок": "Mod & Firmware Catalog", "Поиск модов": "Search Mods", "Фильтр категории": "Category Filter", "Все источники (GitHub + NexusMods)": "All Sources (GitHub + NexusMods)",
    "Уровень 1: GitHub Releases": "Tier 1: GitHub Releases", "Уровень 2: NexusMods (Официальные ссылки)": "Tier 2: NexusMods (Official Links)", "API-ключ NexusMods Premium (опц., на сессию)": "NexusMods Premium API Key (opt., session-only)", "Не сохраняется на диск": "Never saved to disk", "⬇ Скачать выбранные моды": "⬇ Download Selected Mods", "Выбрать набор RDR2 + DS5Dongle": "Select RDR2 + DS5Dongle Bundle",
    "Снять галочки": "Clear Selection", "↻ Обновить каталог": "↻ Refresh Catalog", "+ Добавить свой мод (GitHub / NexusMods)": "+ Add Custom Mod (GitHub / NexusMods)", "Локальный импорт .zip, установка и откат": "Local .zip Import, Install & Rollback", "Обновить": "Refresh", "Установить с бэкапом": "Install with Backup", "Актуальная": "Latest", "⭐ Рекомендуем": "⭐ Recommended", "Только сюжет": "Story Only", "Скачанные": "Downloaded",
    "Принято": "Received", "Отклонено": "Rejected", "Блок. опкодов": "Blocked Opcodes", "Тест: спуск R2": "Test: R2 Weapon", "Тест: неон RGB": "Test: Neon RGB", "Тест: вибрация v3.1": "Test: Rumble v3.1", "Тест фаервола (0xFE)": "Test Firewall (0xFE)", "Журнал DSX UDP пакетов": "DSX UDP Packet Log", "Нет событий.": "No events yet.",
    "Инспектор пакетов F8-Wiretap (арбитраж, HID и DSX)": "F8-Wiretap Inspector (Arbitration, HID Diff & DSX)", "Только чтение · Zero-PII": "Read-Only · Zero-PII", "Только чтение · 0 записей NVS · Zero-PII": "Read-Only · 0 NVS Writes · Zero-PII", "Кольцевой буфер 100": "Ring Buffer 100", "Включить запись F8-Wiretap (опц.)": "Enable F8-Wiretap Recording (Opt-in)", "Фильтр канала": "Channel Filter", "Все каналы": "All Channels",
    "Арбитраж": "Arbitration", "Изменения HID": "HID Diff", "В буфере": "Buffered", "Последний №": "Latest #seq", "Вытеснено": "Dropped", "Очистить": "Clear", "Гайд покупки DualSense и беспроводного подключения на ПК": "DualSense & PC Wireless Hardware Guide", "Топ выбор: BDM-060 (CFI-ZCT2W)": "Top Pick: BDM-060 (CFI-ZCT2W)", "Проверка ревизии по модели / серийному номеру с коробки": "Check Board Revision by Model / Box Serial",
    "Результат проверки": "Lookup Result", "Введите модель или серийник": "Enter model or serial number", "Сравнение ревизий DualSense": "DualSense Board Revisions Comparison", "Двойное подключение (Провод + Беспровод) на Windows": "Dual Connection (Wired + Wireless) on Windows", "🎯 Авто": "🎯 Auto", "🔫 Шутер": "🔫 FPS", "🏎️ Гонки": "🏎️ Race", "🎬 Сюжет": "🎬 Story", "🍃 Эко": "🍃 Eco", "Упор курка": "Trigger Resistance",
    "Спуск оружия": "Weapon Trigger", "Выстрел": "Fired", "Вибрация": "Vibrating", "Демо-режим · Двигайте ползунки ниже, чтобы проверить схему курков": "Demo Mode · Move sliders below to preview trigger curves", "Активны ручные настройки из Pro Lab": "Manual Pro Lab override active", "Вернуть Авто": "Return to Auto",
    "Нажмите «↻ Найти игры» или добавьте локальную папку через «📁 Папки игр».": "Click \"↻ Scan Games\" or add a folder via \"📁 Folders\".", "Мод": "Mod", "ZIP-архив": "ZIP Archive", "Авто-определение по имени архива .zip с NexusMods": "Auto-detect from NexusMods .zip filename", "🧪 Активен Mock-симулятор (без физического DualSense)": "🧪 Mock Simulator active (no physical DualSense)",
    "DualSense (Mock-симулятор)": "DualSense (Mock Simulator)", "RDR2 Direct-HID (мод OldKrab)": "RDR2 Direct-HID (OldKrab Mod)", "Control (Direct-HID мод)": "Control (Direct-HID Mod)", "Выберите тест триггера или вибромотора; Выкл (0x05) немедленно снимает нагрузку.": "Choose a trigger or rumble step; Off (0x05) immediately releases load.",
    "Диагностика опроса HID, дрейфа, круговой ошибки (36 секторов), отскока и безопасный тест актуаторов. Никогда не пишет в NVS/EEPROM контроллера.": "Read-only HID polling, stick drift, 36-sector circularity, snapback & safe actuator bench. Never writes to controller NVS/EEPROM.",
    "Нажмите «Показать паспорт» для генерации Zero-PII отчёта (MAC, серийный номер и локальные пути исключены).": "Click \"Show Passport\" to generate a Zero-PII report (MAC, serial number & local paths excluded).", "По": "Over",
    "мост автоматически уступает HID и 4-кан. WASAPI нативным играм (TLOU 1/2, GTA V Enhanced, KCD II, DOOM: The Dark Ages). По обычному": "the bridge automatically yields HID & 4-ch WASAPI to native games (TLOU 1/2, GTA V Enhanced, KCD II, DOOM: The Dark Ages). Over standard", "автоматически включает профиль и BT 0x32 Audio-to-Haptics.": "it automatically activates your profile and BT 0x32 Audio-to-Haptics.",
    "Силуэт геймпада": "Controller Silhouette", "Вкл (show=...,pad)": "On (show=...,pad)", "Выкл": "Off", "Откл": "Off", "Конфликт": "Conflict", "Окно приложения и горячие клавиши": "App Window & Global Hotkeys", "Трей: активен": "Tray: Active", "Трей: не запущен": "Tray: Not running", "Режим открытия интерфейса": "UI Launch Mode", "Обычная вкладка браузера": "Regular Browser Tab", "Сбросить по умолчанию": "Reset to Defaults",
    "Отдельное окно приложения (Edge/Chrome --app)": "Standalone App Window (Edge/Chrome --app)", "Включить глобальные хоткеи в играх (Win32 RegisterHotKey, опц.)": "Enable global in-game hotkeys (Win32 RegisterHotKey, opt-in)", "Пауза / продолжить мост": "Pause / Resume Bridge", "Переключить пресет (Авто→Шутер→…)": "Cycle Preset (Auto→FPS→…)", "Вкл/выкл Audio-to-Haptics": "Toggle Audio-to-Haptics",
    "Сохранить настройки окна и хоткеев": "Save Window & Hotkey Settings", "Проверка наличия Edge / Chrome…": "Checking Edge / Chrome availability…",
    "Глобальные хоткеи Win32 RegisterHotKey выключены по умолчанию (0 хуков клавиатуры, безопасно для античитов). Кликните поле и нажмите Ctrl/Alt + клавишу.": "Win32 RegisterHotKey global hotkeys are off by default (zero keyboard hooks, anti-cheat safe). Click a field and press Ctrl/Alt + key.", "Edge / Chrome найден — режим отдельного окна доступен.": "Edge / Chrome found — standalone app window mode is available.",
    "Edge / Chrome не найден — будет использована вкладка браузера по умолчанию.": "Edge / Chrome not found — default browser tab will be used.", "В окне интерфейса: Shift+Esc — мгновенный стоп курков (0x05) и моторов · Alt+1..9 — переключение вкладок Pro.": "In-UI shortcuts: Shift+Esc — instant trigger (0x05) & rumble stop · Alt+1..9 — switch Pro tabs.",
    "Настройки окна приложения и горячих клавиш сохранены.": "App window & hotkey settings saved.", "Настройки окна и хоткеев сброшены по умолчанию.": "App window & hotkey settings reset to defaults.", "Экстренный сброс: курки (0x05) и вибрация отключены.": "Panic reset: triggers (0x05) and rumble disabled.", "Список базы игр": "Game database list", "Отменить": "Undo", "⏸ Пауза моста": "⏸ Pause Bridge", "▶ Продолжить": "▶ Resume",
    "🎵 Живая хаптика: Выкл": "🎵 Live Haptics: Off", "🎵 Живая хаптика: Вкл": "🎵 Live Haptics: On", "🎵 Хаптика: Выкл": "🎵 Haptics: Off", "🎵 Хаптика: Вкл": "🎵 Haptics: On", "❓ Справка": "❓ Help", "⌨️ Горячие клавиши и быстрые команды": "⌨️ Keyboard & Global Hotkeys", "Ожидание геймпада": "Waiting for controller", "Подключён (USB-C)": "Connected (USB-C)", "Подключён (Bluetooth)": "Connected (Bluetooth)",
    "Подключён (DS5Dongle)": "Connected (DS5Dongle)", "Демо-режим (Mock)": "Demo Mode (Mock)", "Сопротивление": "Resistance", "Упор": "Stop", "Рабочий стол": "Desktop", "🔋 ошибка": "🔋 error", "Комбинации с геймпада (Couch Mode)": "Gamepad Shortcuts (Couch Mode)", "Включить комбинации (Mute + D-Pad / Touchpad / Options)": "Enable combos (Mute + D-Pad / Touchpad / Options)",
    "Управлять этим окном с геймпада (D-Pad, ✕, ○, L1/R1)": "Navigate this window with gamepad (D-Pad, ✕, ○, L1/R1)", "Комбинации с кнопкой Mute работают поверх любой игры, навигация — только пока открыто это окно.": "Mute combos work over any game; UI navigation only while this window is open.", "Переключить один из 5 режимов (Авто / Шутер / Гонки / Сюжет / Эко)": "Switch between 5 presets (Auto / FPS / Race / Story / Eco)",
    "Усилить или ослабить вибрацию": "Increase or decrease haptics", "Включить или поставить на паузу вибрацию по звуку": "Toggle live audio-to-haptics", "Аккуратно отключить геймпад по Bluetooth": "Gracefully disconnect Bluetooth controller", "Быстрая смена режима (для DualSense Edge)": "Quick preset cycle (DualSense Edge)",
    "Выбор кнопок в этом окне (только когда окно открыто на экране)": "Select buttons in this window (only while visible)", "🛋️ Управление с дивана (выключено по умолчанию)": "🛋️ Couch Mode (off by default)", "Обе функции выключены по умолчанию, чтобы сочетания кнопок никогда не мешали в играх. Не имитирует клавиатуру или мышь.": "Both options are off by default so combos never interfere in games. Does not emulate keyboard or mouse.",
    "Включить сочетания на геймпаде (кнопка Mute + крестовина / Edge Fn)": "Enable gamepad combos (Mute + D-Pad / Edge Fn)", "Включить навигацию по окну геймпадом (только когда окно активно)": "Enable gamepad UI navigation (only while this window is focused)", "Геймпад не подключён · Подключите DualSense — мост подхватит его сам": "Controller disconnected · Connect DualSense — bridge detects it automatically",
    "Пауза моста (Yield) · Курки отпущены вручную": "Bridge Paused (Yield) · Triggers released manually", "Что такое «Авто-уступка игре» (Auto-Yield)?": "What is Auto-Yield?", "5 режимов и 2 ползунка": "5 presets & 2 sliders", "Кабель USB-C / DS5Dongle или Bluetooth?": "USB-C / DS5Dongle vs Bluetooth?", "Моды, иконки и «Вспомогательные загрузчики»": "Mods, icons & helper loaders", "Когда нужен режим «🛠️ Pro»?": "When to use Pro mode?",
    "Когда у игры есть встроенная поддержка DualSense или установлен прямой мод, мост сам временно уступает ей геймпад, чтобы не было двойных нажатий и конфликтов. После выхода из игры мост автоматически возвращается к работе.": "When a game has native DualSense support or a direct mod, the bridge yields automatically to avoid double inputs and resumes after exit.",
    "«Авто» сам подстраивает ощущения под запущенную игру; «Шутер», «Гонки», «Сюжет» и «Эко» позволяют задать характер курков вручную. Ползунки меняют силу сопротивления и отдачи, а кнопка «⚡ Тест в руках» отправляет короткий безопасный импульс.": "Auto adapts feel to the active game; FPS, Race, Story, and Eco set trigger feel manually. Sliders tune strength and Test Feel sends a short pulse.",
    "По кабелю USB-C или через адаптер DS5Dongle доступны HD-вибрация по звуку игры и родная поддержка DualSense в играх. По Bluetooth работают автопрофили и беспроводная вибрация.": "USB-C or DS5Dongle unlocks 4-ch HD audio haptics and native DualSense passthrough. Bluetooth supports auto-profiles and wireless haptics.",
    "Для одной игры часто есть два дополняющих мода — например, адаптивные курки + иконки PlayStation (✕ ○ □ △); их удобно ставить вместе. «Вспомогательные загрузчики» нужны только отдельным модам. Перед входом в онлайн (GTA Online, Red Dead Online) всегда нажимайте «Откатить» в 1 клик.": "Games often pair adaptive triggers with PlayStation icons. Helper loaders are only needed by specific mods. Always click Rollback before entering Online modes.",
    "Простой режим закрывает большинство задач автоматически. Переключайтесь в «🛠️ Pro», если хотите вручную рисовать графики курков, настраивать аудио-эквалайзер, гоночную телеметрию или глубокую диагностику ПК.": "Simple mode handles most tasks automatically. Switch to Pro for custom trigger curves, audio EQ, racing telemetry, and deep PC diagnostics.",
    "Вкладки Pro: Alt+1..Alt+9 · Экстренный стоп: Alt+0 / Shift+Esc · Справка: ? · Закрыть окно: Esc": "Pro tabs: Alt+1..Alt+9 · Panic stop: Alt+0 / Shift+Esc · Help: ? · Close: Esc", "Таймаут удержания DSX (TTL)": "DSX Lease Timeout (TTL)", "5 с (по умолчанию)": "5 s (default)", "15 с": "15 s", "60 с": "60 s", "Sticky (до выхода из игры)": "Sticky (until game exit)", "⚙ Открыть звук Windows": "⚙ Open Windows Sound",
    "DSX UDP TTL: Sticky (удерживается до выхода из игры или сброса).": "DSX UDP TTL: Sticky (held until game exit or reset).", "USB-аудио DualSense заблокировано после Bluetooth": "DualSense USB Audio Locked After Bluetooth", "Доступ к DualSense занят другой программой": "DualSense HID Access Blocked by Another App", "Установлен драйвер HidHide (скрытие контроллеров)": "HidHide Driver Installed (Controller Cloaking)",
    "После перехода с Bluetooth на кабель USB-C 4-канальное аудиоустройство DualSense не активировалось.": "After switching from Bluetooth to USB-C, the 4-channel DualSense audio endpoint did not appear.",
    "Удерживайте кнопку PS 10 секунд до полного выключения геймпада, затем заново подключите кабель USB-C и проверьте устройство Wireless Controller в звуке Windows.": "Hold the PS button for 10 seconds until the controller turns off, then reconnect USB-C and verify Wireless Controller in Windows Sound.", "Вручную": "Manual", "Через наш мост": "Via Bridge", "📋 Команда для Playnite / скрипта": "📋 Playnite / Script Command",
    "⬇ Скачать прошивку адаптера": "⬇ Download Adapter Firmware", "Веб-настройка ↗": "Web Config ↗", "Выкл (0 мин)": "Off (0 min)", "Профиль слота": "Slot Profile", "Аккорды с дивана (Mute + D-Pad / Touchpad / Options, Edge Fn)": "Couch Chords (Mute + D-Pad / Touchpad / Options, Edge Fn)", "Показать все параметры опкодов": "Show all opcode parameters",
    "Режим ожидания Edge: подключите DualSense Edge (PID 0x0DF2) для телеметрии Fn, лепестков и стопоров.": "Edge standby: connect DualSense Edge (PID 0x0DF2) for Fn, paddle & stop telemetry.", "Кнопка Bluetooth разрывает только ACL-канал (IOCTL_BTH_DISCONNECT_DEVICE), сохраняя сопряжение Windows.": "Bluetooth disconnect closes only the ACL link (IOCTL_BTH_DISCONNECT_DEVICE), keeping Windows pairing.",
    "В окне интерфейса: Shift+Esc / Alt+0 — экстренный стоп (0x05) · Alt+1..9 — вкладки Pro · ? — справка.": "In-UI shortcuts: Shift+Esc / Alt+0 — panic stop (0x05) · Alt+1..9 — Pro tabs · ? — help.", "График кривой сопротивления L2 и R2 по 10 зонам хода (0..9).": "L2 & R2 resistance curve across 10 travel zones (0..9).",
    "Перетаскивайте по зонам 0..9 или используйте ←/→, ↑/↓, 0–8, Ctrl+Z/Y.": "Drag across zones 0..9 or use ←/→, ↑/↓, 0–8, Ctrl+Z/Y.", "Компактный обмен профилями и триггерами (DSB1:/DSB2:) с проверкой CRC-32 и фаерволом опкодов.": "Compact trigger & profile sharing (DSB1:/DSB2:) with CRC-32 & opcode firewall.", "Audio-to-Haptics активен": "Audio-to-Haptics enabled", "Синтез 60/160 Гц VCM": "60/160 Hz VCM Synthesis",
    "Bluetooth 0x32 TLV (3 кГц int8)": "Bluetooth 0x32 TLV (3 kHz int8)", "Mock-симулятор потока": "Mock Stream Simulator", "Одиночный (128)": "Single (128)", "Двойной (96, 176)": "Double (96, 176)", "Тройной (64, 128, 192)": "Triple (64, 128, 192)", "Отладка: BT 3 кГц TLV 0x12 (64Б int8)": "Debug: BT 3 kHz TLV 0x12 (64B int8)",
    "Нажмите кнопку теста для проверки изолированного канала VCM или USB-динамика.": "Click a test button to probe an isolated VCM or USB speaker channel.", "Win11 20348+ Доступен": "Win11 20348+ Ready", "Авто-захват активной игры (F7 Game-Follow)": "Auto-capture active game (F7 Game-Follow)", "Включить VCM микро-щелчки триггеров (опц.)": "Enable VCM trigger micro-detents (opt-in)", "Выкл (Opt-in)": "Off (Opt-in)",
    "Опц. · 250 Гц HID → VCM": "Opt-in · 250 Hz HID → VCM", "Режим ADS L2→R2 (безопасный при R2 < 16)": "ADS L2→R2 Mode (release-safe R2 < 16)", "Только этот процесс и его дерево (снять — исключить процесс из системного звука)": "Capture only this process tree (uncheck to exclude it from system loopback)", "Источник: Вся система (системный звук)": "Source: Entire system (system loopback)",
    "100 Гц фильтр ВЧ Баттерворта 2-го порядка → 5 мс шумодав (20 мс открытие, 30 мс упреждение, −30 дБ пол) → +12 дБ мягкое ограничение tanh.": "100 Hz 2nd-order Butterworth HPF → 5 ms noise gate (20 ms attack, 30 ms lookahead, −30 dB floor) → +12 dB tanh soft clip.", "Win11 Build 26300+: можно захватить аудио одного процесса без Discord и браузера.": "Win11 Build 26300+: capture a single game process excluding Discord and browsers.",
    "Управление громкостью, маршрутизацией аудио (0x08 Наушники · 0x28 Динамик+Наушники · 0x38 Динамик), LED и моторами.": "Volume, audio routing (0x08 Headphones · 0x28 Speaker+HP · 0x38 Speaker), LED & motor control.",
    "Чистый VCM-синтез коротких тактильных щелчков при прохождении L2/R2 через заданные пороги (без изменения HID-опкодов триггеров).": "Pure VCM tactile micro-clicks as L2/R2 cross detent thresholds (zero HID trigger opcode changes).",
    "Чистый ctypes WASAPI loopback (0x88060000, защита тишины 10 мс, MMCSS «Pro Audio») → USB 4-кан. (без AUTOCONVERTPCM, строгий фильтр VID_054C) или BT 0x32 TLV (10.67 мс). Автопауза при родном USB-режиме игр!": "Pure ctypes WASAPI loopback (0x88060000, 10 ms silence guard, MMCSS Pro Audio) → USB 4-ch (no AUTOCONVERTPCM, VID_054C filter) or BT 0x32 TLV (10.67 ms). Auto-pauses for native USB games!",
    "Тест: Dirt Rally 2.0 / WRC": "Test: Dirt Rally 2.0 / WRC", "Тест: ETS2 / ATS (SCS)": "Test: ETS2 / ATS (SCS)", "UDP-порт DSU (1..65535; порт 3240 зарезервирован)": "DSU UDP Port (1..65535; port 3240 reserved)", "(800B) и AC EVO": "(800B) & AC EVO", "Codemasters пак.": "Codemasters pkts", "F1 пак.": "F1 pkts", "Forza пак.": "Forza pkts", "SCS SHM пак.": "SCS SHM pkts",
    "Dolphin / Cemu / Yuzu / Ryujinx / Steam → 127.0.0.1:26760 (только loopback, калибровка IMU 0x05 read-only, 0 записей NVS).": "Dolphin / Cemu / Yuzu / Ryujinx / Steam → 127.0.0.1:26760 (loopback-only, read-only IMU 0x05 calibration, 0 NVS writes).",
    "Поддержка Codemasters Extradata v3 (Dirt Rally 2.0 / EA WRC / GRID на UDP :20778) и SCS Telemetry SDK (Euro Truck Simulator 2 / American Truck Simulator через Local\\SCSTelemetry).": "Supports Codemasters Extradata v3 (Dirt Rally 2.0 / EA WRC / GRID on UDP :20778) & SCS Telemetry SDK (ETS2 / ATS via Local\\SCSTelemetry).",
    "Нажмите «Найти установленные игры» для сканирования библиотек.": "Click \"Scan Installed Games\" to scan local libraries.", "База игр (": "Game Database (", "Сюжет / Экшен": "Story / Action", "Родной DualSense (авто-уступка)": "Native DualSense (Auto-Yield)", "Гироскоп DSU (:26760)": "DSU Motion (:26760)", "Гироскоп DSU (эмуляторы)": "DSU Motion (Emulators)", "Уровень 2: NexusMods": "Tier 2: NexusMods",
    "Адаптер DS5Dongle (.uf2)": "DS5Dongle Adapter (.uf2)", "Загрузчик модов": "Mod Loader", "Иконки / ассеты игры": "Game Icons / Assets", "Сопутствующий инструмент": "Companion Tool", ".zip архив": ".zip Archive", ".uf2 прошивка": ".uf2 Firmware", ".rar (ручная распаковка)": ".rar (manual extract)", ".exe (без автозапуска)": ".exe (no auto-exec)", "Сохранить .zip в downloads/mods/": "Save .zip to downloads/mods/",
    "Пока нет скачанных артефактов в downloads/mods/.": "No downloaded artifacts in downloads/mods/ yet.", "Установленных через Mod Hub .zip модов пока нет.": "No .zip mods installed via Mod Hub yet.", "1. Загрузить локальный .zip (напр. с NexusMods)": "1. Upload Local .zip (e.g. from NexusMods)", "2. Установить скачанный .zip в папку игры (с авто-бэкапом)": "2. Install Staged .zip into Game Folder (with Auto-Backup)",
    "3. Скачанные артефакты (SHA-256) и Установленные моды (1-клик откат)": "3. Staged Artifacts (SHA-256) & Installed Mods (1-Click Rollback)", "ID мода (для привязки)": "Mod ID (to bind)", "Архив .zip (Zip-Slip & Symlink защита)": ".zip Archive (Zip-Slip & Symlink Protected)", "Игра для установки": "Target Game", "Подготовленный мод": "Staged Mod", "Нет загруженных .zip": "No staged .zip files",
    "— выберите найденную игру —": "— select detected game —", "HTTPS-allowlist (GitHub Releases + официальный API NexusMods). Проверяет SHA-256 / SHA256SUMS. Установщики": "HTTPS-allowlist (GitHub Releases + official NexusMods API). Verifies SHA-256 / SHA256SUMS. Installers", "сохраняются в": "are saved to", "и НИКОГДА не запускаются автоматически.": "and NEVER auto-executed.", "Без автозапуска": "No Auto-Exec",
    "⚠ Только сюжет": "⚠ Story Only", "⚠ Требует Direct-HID Yield": "⚠ Requires Direct-HID Yield", "⭐ В пару · иконки PlayStation": "⭐ Pair · PlayStation Icons", "⭐ Для беспровода · прошивка Pico 2 W": "⭐ Wireless · Pico 2 W Firmware", "⭐ Рекомендуем · все формы оружия": "⭐ Recommended · All Weapons", "⭐ Рекомендуем · глубже родных курков": "⭐ Recommended · Deeper Triggers",
    "Событий нет. Включите F8-Wiretap для записи арбитража, HID-Diff и DSX UDP.": "No events yet. Enable F8-Wiretap to record arbitration, HID diffs & DSX UDP.", "Нажмите любую кнопку теста или отправьте UDP JSON на активный локальный порт DSX.": "Click any test button or send UDP JSON to the active local DSX port.",
    "Открытый протокол (типы 0..11) на локальном UDP-порту (по умолчанию": "Open protocol (types 0..11) on local UDP port (default", "или порт": "or port", ") для модов RDR2-DSX-Rumble, GTA V, Skyrim SE, Cyberpunk.": ") for RDR2-DSX-Rumble, GTA V, Skyrim SE & Cyberpunk mods.", "Полный": "Full", "Компактный": "Compact", "Минимальный": "Minimal", "Полоса": "Bar", "Лента": "Strip", "Тёмная": "Dark", "Светлая": "Light", "Стекло": "Glass",
    "Минимал": "Minimal", "Киберспорт": "Esports", "Хромакей #00B140": "Chroma #00B140", "Вкл (blur=1)": "On (blur=1)", "Выкл — 0 GPU-лагов": "Off — 0 GPU lag", "90% (по умолч.)": "90% (default)", "Показывать «Ожидание»": "Show Waiting", "Скрывать при отключении": "Hide when offline", "Русский (ru)": "Russian (ru)", "📶 Открыть Bluetooth Windows": "📶 Open Windows Bluetooth", "Закрыть уведомление": "Dismiss notification",
    "Bluetooth-адаптер (BLUETOOTH_RADIO)": "Bluetooth Adapter (BLUETOOTH_RADIO)", "TCP-порт 3240 занят (изоляция USB/IP) (PORT_3240_CONFLICT)": "TCP Port 3240 Busy (USB/IP Isolation) (PORT_3240_CONFLICT)", "Версия драйвера usbip-win2 (USBIP_WIN2_DRIVER)": "usbip-win2 Driver Version (USBIP_WIN2_DRIVER)", "Готовность DS5Dongle / Pico 2 W (DS5_DONGLE_READINESS)": "DS5Dongle / Pico 2 W Readiness (DS5_DONGLE_READINESS)",
    "Контроллер DualSense и аудиоустройства (DUALSENSE_HARDWARE)": "DualSense Controller & Audio Devices (DUALSENSE_HARDWARE)", "Опциональные виртуальные драйверы (ViGEmBus / HidHide) (VIRTUAL_GAMEPAD_DRIVERS)": "Optional Virtual Drivers (ViGEmBus / HidHide) (VIRTUAL_GAMEPAD_DRIVERS)", "Состояние 4-кан. аудиовыхода DualSense (DUALSENSE_HAPTICS_ENDPOINT_HEALTH)": "DualSense 4-ch Haptics Audio Health (DUALSENSE_HAPTICS_ENDPOINT_HEALTH)",
    "Уровень микрофона DualSense (Windows 0%) (DUALSENSE_MIC_ZERO_VOLUME)": "DualSense Mic Level (Windows 0%) (DUALSENSE_MIC_ZERO_VOLUME)",
    "Безопасная проверка только для чтения: Windows 10/11 WASAPI loopback (Build 20348+), изоляция порта 3240 (напр. RuDesktop), версия usbip2_ude, Bluetooth, HID и 4-канальный звук DualSense.": "Read-only diagnostics: Windows 10/11 WASAPI loopback (Build 20348+), port 3240 isolation (e.g. RuDesktop), usbip2_ude version, Bluetooth, HID & DualSense 4-ch audio.",
    "Контроллер DualSense не найден. Мост находится в режиме ожидания (Standby).": "DualSense controller not found. Bridge is in Standby mode.", "Контроллер DualSense (USB/BT) и донгл Pico 2 W сейчас не обнаружены.": "DualSense controller (USB/BT) and Pico 2 W dongle are currently not detected.",
    "USB-аудиовыход DualSense не найден (норма при BT или без геймпада).": "DualSense USB audio endpoint not found (normal on BT or when disconnected).", "Активный микрофон DualSense не найден (норма при Bluetooth или без геймпада).": "Active DualSense microphone not found (normal on Bluetooth or when disconnected).", "ViGEmBus: не установлен, HidHide: не установлен.": "ViGEmBus: not installed, HidHide: not installed.",
    "Активный Bluetooth-адаптер сейчас не обнаружен (адаптер отклюён или отсутствуют активные устройства).": "No active Bluetooth adapter detected (adapter disabled or no active devices).", "TCP-порт 3240 занят службой RuDesktop usbipd.exe (<path>). Не останавливайте и не перезаписывайте эту службу.": "TCP port 3240 is held by RuDesktop usbipd.exe (<path>). Do not stop or overwrite this service.",
    "Настраивайте будущий USB/IP-мост (OpenDS, DualSenseClient, HIDMaestro, ZerkSense5) на порт 3241+ вместо 3240.": "Configure any USB/IP bridge (OpenDS, DualSenseClient, HIDMaestro, ZerkSense5) on port 3241+ instead of 3240.",
    "Не трогайте драйвер, пока он нужен RuDesktop; создайте точку восстановления перед обновлением до usbip-win2 v0.9.8.1.": "Leave the driver untouched while RuDesktop needs it; create a restore point before upgrading to usbip-win2 v0.9.8.1.",
    "Опционально: ставьте ViGEmBus v1.22.0 + HidHide v1.5.230.0 только для эмуляции X360 в старых играх без нативной поддержки DualSense.": "Optional: install ViGEmBus v1.22.0 + HidHide v1.5.230.0 only for X360 emulation in legacy games without native DualSense support.", "Подключите DualSense по USB-C (удерживайте PS 10 сек после Bluetooth).": "Connect DualSense via USB-C (hold PS for 10 s after Bluetooth).",
    "Подключите DualSense по кабелю USB-C или используйте Bluetooth 5.0+ адаптер / DS5Dongle на базе Pico 2 W.": "Connect DualSense via USB-C cable or use a Bluetooth 5.0+ adapter / Pico 2 W DS5Dongle.", "Беспровод #1 (Рекомендуется): Raspberry Pi Pico 2 W + прошивка awalol/DS5Dongle v0.8.0 (MIT)": "Wireless #1 (Recommended): Raspberry Pi Pico 2 W + awalol/DS5Dongle v0.8.0 (MIT)",
    "Беспровод #2 (Обычный Bluetooth для настольного ПК): PCIe Intel AX200 / AX210 (НЕ CNVi!) или USB TP-Link UB500 Plus / ASUS USB-BT500": "Wireless #2 (Standard PC Bluetooth): PCIe Intel AX200 / AX210 (NON-CNVi!) or USB TP-Link UB500 Plus / ASUS USB-BT500", "Вариант 1 (Провод): Кабель USB-C с передачей данных (2–3 м)": "Option 1 (Wired): USB-C Data Cable (2–3 m)",
    "Стики: ALPS | DS5Dongle: Полная поддержка": "Sticks: ALPS | DS5Dongle: Full support", "Стики: ALPS (апгрейд до TMR) | DS5Dongle: Полная поддержка": "Sticks: ALPS (TMR upgradeable) | DS5Dongle: Full support", "Стики: ALPS (апгрейд до TMR) | DS5Dongle: Полная поддержка в v0.8.0 (#141, #235 исправлены)": "Sticks: ALPS (TMR upgradeable) | DS5Dongle: Full support in v0.8.0 (#141, #235 fixed)",
    "Стики: ALPS (ранний дрифт) | DS5Dongle: Поддерживается, но железо устарело": "Sticks: ALPS (early drift) | DS5Dongle: Supported, aging hardware", "Стики: Сменные модули ALPS | DS5Dongle: Открытые баги в DS5Dongle (#269, #285, #292)": "Sticks: Swappable ALPS modules | DS5Dongle: Open bugs (#269, #285, #292)",
    "Признак: Новая маркировка CFI-ZCT2W / AK8CFIZCT2 на коробке и спинке геймпада | Триггеры: Усиленные шестерни и пружины R2/L2": "ID: New CFI-ZCT2W / AK8CFIZCT2 label on box & back | Triggers: Reinforced R2/L2 gears & springs", "Признак: FCC ID AK8CFIZCT1B, 2-й символ серийного номера = '5' | Триггеры: Надёжный обновлённый механизм": "ID: FCC ID AK8CFIZCT1B, 2nd serial char = '5' | Triggers: Reliable updated mechanism",
    "Признак: FCC ID AK8CFIZCT1B, 2-й символ серийного номера = '4' | Триггеры: Усиленные (лучше 010/020)": "ID: FCC ID AK8CFIZCT1B, 2nd serial char = '4' | Triggers: Reinforced (better than 010/020)",
    "Признак: FCC ID AK8CFIZCT1A, 2-й символ серийного номера = '3' | Триггеры: Усиленные пружины и редукторы (переработанный узел L2/R2)": "ID: FCC ID AK8CFIZCT1A, 2nd serial char = '3' | Triggers: Reinforced springs & gears (revised L2/R2)",
    "Признак: FCC ID AK8CFIZCT1A, 2-й символ серийного номера = '2' | Триггеры: Тонкие пружины R2/L2 (чаще ломаются)": "ID: FCC ID AK8CFIZCT1A, 2nd serial char = '2' | Triggers: Thin R2/L2 springs (prone to break)",
    "Признак: FCC ID AK8CFIZCT1 (без суффикса A/B), 2-й символ серийного номера = '1' | Триггеры: Тонкие пружины R2/L2 первой ревизии (чаще ломаются)": "ID: FCC ID AK8CFIZCT1 (no A/B suffix), 2nd serial char = '1' | Triggers: Gen-1 thin R2/L2 springs",
    "Признак: Сменные модули стиков + задние лепестки | Триггеры: Механические ограничители хода + адаптивные": "ID: Swappable stick modules + back paddles | Triggers: Mechanical travel stops + adaptive", "✓ Нулевая задержка, одновременная зарядка, 0 драйверов и 0 риска античита": "✓ Zero latency, simultaneous charging, 0 drivers & 0 anti-cheat risk",
    "✓ 100% нативные триггеры и 4-кан. аудио-хаптика в TLOU 1/2, GTA V Enhanced, Cyberpunk 2077, Spider-Man и новинках (для RDR2 — через мод OldKrab из Mod Hub)": "✓ 100% native triggers & 4-ch HD haptics in TLOU 1/2, GTA V Enhanced, Cyberpunk 2077, Spider-Man & newer titles (RDR2 via OldKrab mod in Mod Hub)",
    "✓ Памятка USB-after-BT: если геймпад был по BT, зажмите кнопку PS на 10 сек (выключение), затем подключите кабель": "✓ USB-after-BT tip: if used over BT, hold PS for 10 s (power off), then plug in USB-C", "⚠ Не берите зарядные кабели без линий данных (USB 2.0/3.0 Data обязательны)": "⚠ Avoid charge-only cables without data lines (USB 2.0/3.0 Data required)",
    "✓ Windows и игры видят геймпад как НАТИВНЫЙ USB DualSense (работает всё в TLOU 1/2, GTA V Enhanced, Returnal, KCD II, DOOM: The Dark Ages)": "✓ Windows & games see a NATIVE USB DualSense (full features in TLOU 1/2, GTA V Enhanced, Returnal, KCD II, DOOM: The Dark Ages)",
    "✓ 0 системных драйверов на ПК, 0 риска kernel-античитов (Vanguard / EAC / Ricochet)": "✓ 0 PC kernel drivers, 0 kernel anti-cheat risk (Vanguard / EAC / Ricochet)", "✓ 0 конфликта с локальными USB/IP-службами на порту TCP 3240 (например, RuDesktop)": "✓ 0 conflict with local USB/IP services on TCP port 3240 (e.g. RuDesktop)",
    "✓ В v0.8.0 исправлены баги BDM-060 / CFI-ZCT2W (#141, #235); веб-конфигуратор: https://ds5-0.8.awalol.eu.org": "✓ v0.8.0 fixes BDM-060 / CFI-ZCT2W bugs (#141, #235); web configurator: https://ds5-0.8.awalol.eu.org", "⚠ Для DualSense Edge (CFI-ZCP1) остаются открытые баги #269/#285/#292 — берите стандартный BDM-060": "⚠ DualSense Edge (CFI-ZCP1) still has open bugs #269/#285/#292 — choose standard BDM-060",
    "✓ Intel AX200 / AX210 через PCIe работают на любых десктопных чипсетах (включая старые платформы вроде Intel X99) без ограничений Intel CNVi": "✓ PCIe Intel AX200 / AX210 work on any desktop chipset (including older Intel X99 platforms) without Intel CNVi lock-in",
    "✓ TP-Link UB500 Plus (BT 5.4) и ASUS USB-BT500 построены на проверенном Realtek RTL8761B/BU": "✓ TP-Link UB500 Plus (BT 5.4) and ASUS USB-BT500 use proven Realtek RTL8761B/BU chips", "✓ Работает со встроенным BT Audio-to-Haptics (отчёт 0x32 TLV) и автопрофилями в DS5SenseLink": "✓ Works with built-in BT Audio-to-Haptics (0x32 TLV report) and auto-profiles in DS5SenseLink",
    "⚠ НИКОГДА не покупайте M.2 Intel CNVi карты (AX101 / AX201 / AX211) для старых десктопных чипсетов вроде Intel X99 или плат AMD — они физически не поддерживают CNVi!": "⚠ NEVER buy M.2 Intel CNVi cards (AX101 / AX201 / AX211) for older Intel X99 or AMD motherboards — they lack CNVi hardware!",
    "⚠ USB BT-донгл обязательно включайте через короткий удлинитель USB 2.0 вдали от портов USB 3.0 (защита от 2.4 ГГц помех)": "⚠ Always plug USB BT dongles into a short USB 2.0 extension away from USB 3.0 ports (avoids 2.4 GHz interference)",
    "Если у вас есть беспроводной адаптер DS5Dongle (Raspberry Pi Pico 2 W), подключите его к USB (в режиме прошивки появится диск RPI-RP2 / RP2350) — настройки появятся автоматически. Прошитый адаптер определяется как обычный USB-кабель.": "If you have a DS5Dongle wireless adapter (Raspberry Pi Pico 2 W), plug it into USB (in flashing mode an RPI-RP2 / RP2350 drive appears) — settings appear automatically. A flashed adapter appears as a standard USB cable.",
    "После прошивки ds5-bridge-v0.8.0.uf2: зажмите PS + Create/Share на DualSense, затем нажмите кнопку на Pico 2 W (сканирование 30с); веб-настройка: ds5-0.8.awalol.eu.org.": "After flashing ds5-bridge-v0.8.0.uf2: hold PS + Create/Share on DualSense, then press the button on Pico 2 W (30s scan); web config: ds5-0.8.awalol.eu.org.",
    "Прошивка .uf2 для Raspberry Pi Pico 2 W (v0.8.0 исправляет проблемы CFI-ZCT2W/BDM-060). 0 драйверов на ПК, 0 риска античита.": ".uf2 firmware for Raspberry Pi Pico 2 W (v0.8.0 fixes CFI-ZCT2W/BDM-060). 0 PC drivers, 0 anti-cheat risk.",
    "Прямой мод для сюжетного режима RDR2 (револьверы, винтовки, лук, лассо). Авто-уступка игре включается автоматически при установке, чтобы мост не конфликтовал с модом.": "Direct Story-Mode mod for RDR2 (revolvers, rifles, bow, lasso). Auto-Yield enables automatically on install to prevent bridge conflicts.",
    "Работает через встроенный мост DS5SenseLink (чистый C++ .asi + меню F11). Требует только ScriptHookRDR2 и Ultimate ASI Loader.": "Works via built-in DS5SenseLink bridge (pure C++ .asi + F11 menu). Requires only ScriptHookRDR2 & Ultimate ASI Loader.",
    "Заменяет Xbox-иконки на кнопки PlayStation в RDR2. Откройте официальную страницу в 1 клик и перетащите скачанный .zip сюда.": "Replaces Xbox prompts with PlayStation buttons in RDR2. Open the official page in 1 click and drop the downloaded .zip here.",
    "Базовый загрузчик .asi плагинов (dinput8.dll / version.dll) для RDR2 (OldKrab, RDR2 DSX Rumble) и модов GTA V Legacy.": "Core .asi plugin loader (dinput8.dll / version.dll) for RDR2 (OldKrab, RDR2 DSX Rumble) and GTA V Legacy mods.",
    "Дополнительный .NET загрузчик для сторонних C#-модов RDR2 (не нужен для OldKrab и RDR2-DSX-Rumble v1.8.2). Архив .rar для ручной распаковки через 7-Zip/WinRAR.": "Optional .NET loader for third-party C# RDR2 mods (not needed for OldKrab or RDR2-DSX-Rumble v1.8.2). .rar archive for manual 7-Zip/WinRAR extraction.",
    "Дополнительная библиотека UI-меню для сторонних C#-модов GTA V / RDR2 (для основных DualSense-модов каталога не требуется).": "Optional UI menu library for third-party C# GTA V / RDR2 mods (not needed for core catalog DualSense mods).",
    "Обязательный .NET загрузчик для dualsense4GTA5 и DualSenseV в GTA V Legacy. Для GTA V >= 1.0.3258 используйте scripthookvdotnet-nightly (v3.6.0 вылетает по F4).": "Required .NET loader for dualsense4GTA5 & DualSenseV in GTA V Legacy. For GTA V >= 1.0.3258 use scripthookvdotnet-nightly (v3.6.0 crashes on F4).",
    "Архив .rar для GTA V Legacy (оружие и подсветка через встроенный мост; LemonUI встроен). Распакуйте из downloads/mods/.": ".rar archive for GTA V Legacy (weapons & lightbar via built-in bridge; LemonUI bundled). Extract from downloads/mods/.",
    "Архив .rar сохраняется в downloads/mods/ для ручной распаковки через 7-Zip/WinRAR. Работает через встроенный мост с ScriptHookVDotNet и NativeUI.": ".rar archive saved to downloads/mods/ for manual 7-Zip/WinRAR extraction. Works via built-in bridge with ScriptHookVDotNet & NativeUI.",
    "Расширенные профили адаптивных триггеров Cyberpunk 2077 (NexusMods #4156). Поддерживает безопасную локальную установку .zip с бэкапом и откатом в 1 клик.": "Expanded Cyberpunk 2077 adaptive trigger profiles (NexusMods #4156). Supports safe local .zip install with backup & 1-click rollback.",
    "Луки, магия и щиты Skyrim SE/AE через встроенный мост DS5SenseLink. Безопасный локальный импорт .zip.": "Bows, magic & shields for Skyrim SE/AE via built-in DS5SenseLink bridge. Safe local .zip import.", "Адаптер адаптивных триггеров, USB HD-вибрации и подсветки для Fallout 4 (x64, требует InputNext).": "Adaptive triggers, USB HD haptics & lightbar adapter for Fallout 4 (x64, requires InputNext).",
    "Адаптер адаптивных триггеров, USB HD-вибрации и подсветки для Skyrim SE (x64, требует InputNext).": "Adaptive triggers, USB HD haptics & lightbar adapter for Skyrim SE (x64, requires InputNext).", "Базовый открытый модуль ввода для DualSense/Edge с проверкой SHA256SUMS. Нужен для работы адаптеров InputNextAdapters.": "Open-source DualSense/Edge input core with SHA256SUMS verification. Required by InputNextAdapters.",
    "Базовая C++ библиотека и агент адаптивных триггеров DualSense (MIT) для серии модов tpetsas.": "Core C++ DualSense adaptive trigger library & agent (MIT) for the tpetsas mod series.", "Альтернативный открытый мост вибрации (MIT). В DS5SenseLink уже встроена собственная живая аудио-вибрация.": "Alternative open-source haptics bridge (MIT). DS5SenseLink already includes built-in live audio-to-haptics.",
    "Внешний мост DualSense и оболочка для донгла Pico 2 W (лицензия AGPL-3.0).": "External DualSense bridge & Pico 2 W dongle companion (AGPL-3.0).", "Помощник руления, профилей и адаптивных триггеров DualSense для Assetto Corsa (CSP).": "Steering, profiles & DualSense adaptive triggers companion for Assetto Corsa (CSP).", "Популярная C++ утилита DualSenseY v2 (релиз 59, MIT).": "Popular C++ DualSenseY v2 utility (release 59, MIT).",
    "Специализированный Windows-компаньон (.exe) для Forza Horizon 4/5/6 с проверкой .sha256 — не запускается автоматически. В DS5SenseLink также уже встроен приёмник телеметрии Forza.": "Dedicated Windows companion (.exe) for Forza Horizon 4/5/6 with .sha256 check — never auto-executed. DS5SenseLink also includes a built-in Forza telemetry listener.",
    "Установщик _Setup.exe (MIT) для DOOM 2016. Автозапуск отключён в целях безопасности.": "_Setup.exe installer (MIT) for DOOM 2016. Auto-execution disabled for safety.", "Установщик _Setup.exe (MIT). Скачивается в downloads/mods/ с расчётом SHA-256 — никогда не запускается автоматически.": "_Setup.exe installer (MIT). Downloaded to downloads/mods/ with SHA-256 check — never auto-executed.",
    "Установщик _Setup.exe (MIT). Требует ручного подтверждения запуска после проверки SHA-256.": "_Setup.exe installer (MIT). Requires manual launch confirmation after SHA-256 verification.", "Утилита .exe (MIT), не дающая родной вибрации и куркам DualSense отключаться в Silent Hill 2 Remake.": ".exe utility (MIT) keeping native DualSense haptics & triggers active in Silent Hill 2 Remake.", "Своя": "Custom",
    "Только чтение манифестов и реестра: Steam, Epic Games, GOG, Xbox / Game Pass, EA App, Ubisoft Connect, Battle.net, Rockstar и выбранные папки. Никогда не меняет файлы игр.": "Read-only scan of manifests & registry: Steam, Epic Games, GOG, Xbox / Game Pass, EA App, Ubisoft Connect, Battle.net, Rockstar & custom folders. Never modifies game files.",
    "Активный Bluetooth-адаптер сейчас не обнаружен (адаптер отключён или отсутствуют активные устройства).": "No active Bluetooth adapter detected (adapter disabled or no active devices).", "Альтернатива · внешний мост вибрации": "Alternative · External Haptics Bridge", "Альтернатива · нативная база InputNext": "Alternative · InputNext Native Core", "Альтернатива · с подсветкой героев": "Alternative · Hero Lightbar",
    "Альтернатива · через наш мост": "Alternative · Via Built-in Bridge", "Базовый модуль · для адаптеров InputNext": "Core Module · For InputNext Adapters", "Библиотека · база для модов tpetsas": "Library · Core for tpetsas Mods", "Дополнительный загрузчик · C# в RDR2": "Optional Loader · C# for RDR2", "Дополнительный загрузчик · меню скриптов": "Optional Loader · Script Menus",
    "Загрузчик · базовый ASI-загрузчик": "Loader · Core ASI Loader", "Загрузчик · для модов GTA V Legacy": "Loader · For GTA V Legacy Mods", "Компаньон · альтернативная утилита": "Companion · Alternative Tool", "Компаньон · для Assetto Corsa (CSP)": "Companion · Assetto Corsa (CSP)", "Компаньон · для донгла Pico 2 W": "Companion · Pico 2 W Dongle", "⭐ Рекомендуем · курки и HD-вибрация": "⭐ Recommended · Triggers & HD Haptics",
    "⭐ Рекомендуем · курки и вибрация": "⭐ Recommended · Triggers & Haptics", "⭐ Рекомендуем · луки, магия и щиты": "⭐ Recommended · Bows, Magic & Shields", "⭐ Рекомендуем · оружие и вождение": "⭐ Recommended · Weapons & Driving", "⭐ Рекомендуем · резак и весь арсенал": "⭐ Recommended · Cutter & Full Arsenal", "⭐ Рекомендуем · стволы и модули": "⭐ Recommended · Weapons & Mods",
    "⭐ Рекомендуем · тонкая настройка Forza": "⭐ Recommended · Forza Fine-Tuning", "⭐ Рекомендуем · фикс отвала вибрации": "⭐ Recommended · Haptics Drop Fix", "Указать путь к папке игры вручную (опционально)": "Specify game folder path manually (optional)",
    "Применить": "Apply", "Добавить папку": "Add Folder", "Сохранить игру": "Save Game", "Название": "Title", "Имя .exe": ".exe Name", "Ожидание": "Standby", "Версия": "Version", "Тип файла": "File Type", "Сим. L2": "Sim L2", "Сим. R2": "Sim R2", "выкл": "off", "упор": "feedback", "спуск": "weapon", "вибрация": "vibration", "лук": "bow", "галоп": "gallop", "пулемёт": "machine", "Спуск": "Weapon", "Вибр.": "Vib", "Лук": "Bow", "Галоп": "Gallop", "Пулем.": "Machine",
    "+ Добавить свою игру (автономная или портативная установка)": "+ Add Custom Game (standalone or portable install)", "BT: PS + Create (3с)": "BT: PS + Create (3s)", "DS5Dongle · Сброс BT: PS 10с": "DS5Dongle · BT Reset: PS 10s", "USB-C: HD-вибрация": "USB-C: HD Haptics", "Дополнительные папки пока не добавлены.": "No custom folders added yet.", "Конфликтов не обнаружено — звук Windows, Steam Input и USB/BT работают штатно.": "No conflicts detected — Windows audio, Steam Input & USB/BT look healthy.",
    "Мост только ищет .exe игр для чтения (глубина до 4–5 папок, включая Unreal Engine, без системных и сетевых папок).": "Bridge only scans game .exe files read-only (depth 4–5 incl. Unreal Engine, skipping system & network folders).", "Подключите DualSense по USB-C, через DS5Dongle или Bluetooth — мост подхватит его сам.": "Connect DualSense via USB-C, DS5Dongle, or Bluetooth — the bridge detects it automatically.", "Подключите геймпад DualSense": "Connect DualSense Controller", "📁 Свои папки с играми (если игра не в Steam / Epic)": "📁 Custom Game Folders (non-Steam / non-Epic)",
    "DualSense не подключён": "DualSense Disconnected", "🧪 Включить Mock-симулятор": "🧪 Enable Mock Simulator", "Контроллер DualSense не подключён — ожидание USB-C / DS5Dongle / Bluetooth…": "DualSense controller not connected — waiting for USB-C / DS5Dongle / Bluetooth…", "Режим ожидания DualSense: подключите контроллер (или включите Mock-симулятор) для теста актуаторов.": "DualSense Standby: connect a controller (or enable Mock Simulator) to test actuators.",
    "Steam Input и нативный DualSense SDK (STEAM_INPUT_CONFLICT)": "Steam Input & Native DualSense SDK (STEAM_INPUT_CONFLICT)", "Конфликтов со Special K и PadWave не обнаружено.": "No Special K or PadWave conflicts detected.", "Конфликтующие HID-программы для DualSense (COMPETING_HID_APPS)": "Competing DualSense HID Apps (COMPETING_HID_APPS)", "Конфликтующие HID-ремапперы DualSense не обнаружены.": "No competing DualSense HID remappers detected.", "Маршрутизация звука Windows по умолчанию (AUDIO_DEFAULT_HIJACK)": "Windows Default Audio Routing (AUDIO_DEFAULT_HIJACK)",
    "Попроцессный захват звука (WASAPI) (OS_AUDIO_LOOPBACK)": "Per-Process Audio Capture (WASAPI) (OS_AUDIO_LOOPBACK)", "Порт DSX UDP 6969 (DSX_UDP_PORT)": "DSX UDP Port 6969 (DSX_UDP_PORT)", "Совместимость со Special K и PadWave (SPECIAL_K_PADWAVE_CONFLICT)": "Special K & PadWave Compatibility (SPECIAL_K_PADWAVE_CONFLICT)", "Устройства звука Windows по умолчанию не перехвачены контроллером DualSense.": "Windows default audio devices are not hijacked by DualSense.", "Сохранить свой мод": "Save Custom Mod", "ID игр (через запятую, опц.)": "Game IDs (comma-separated, opt.)", "SHA-256 (опц., 64 hex)": "SHA-256 (opt., 64 hex)", "Источник (HTTPS allowlist)": "Source (HTTPS allowlist)",
    "Название мода": "Mod Name", "Папка игры (ручной ввод)": "Game Folder (manual path)", "Репозиторий / идентификатор": "Repository / Identifier", "Ссылка релиза / API (HTTPS)": "Release / API URL (HTTPS)", "Страница мода (HTTPS)": "Mod Page URL (HTTPS)", "Нейтральные курки, синяя подсветка PS, аудио-хаптика сохранена.": "Neutral triggers, PS blue lightbar, audio haptics preserved.", "Чёткий упор прицела на L2 и резкий спуск на R2.": "Crisp ADS resistance on L2 and sharp rifle break on R2.", "Прогрессивная педаль тормоза на L2 и вибрация ABS 28 Гц на R2.": "Progressive brake pedal on L2 and 28 Hz ABS pulse on R2.",
    "Плавный фокус на L2 и натяжение тетивы со срывом на R2.": "Smooth focus on L2 and bow draw with snap release on R2.", "Плотный прицел на L2 и автоматическая отдача ПП на R2.": "Firm ADS on L2 and automatic SMG kick on R2.", "Упругий выстрел паутиной на R2 и мягкий рывок на L2.": "Elastic web-shoot on R2 and smooth web-pull on L2.", "Устойчивый прицел на L2 и чёткий лук/револьвер на R2 (для BT).": "Steady aim on L2 and crisp bow/revolver break on R2 (BT).", "Тяжёлый прицел Dead-Eye на L2 и спуск револьвера на R2.": "Heavy Dead-Eye aim on L2 and revolver trigger on R2.", "Прогрессивный тормоз/прицел на L2 и упругий газ/стрельба на R2.": "Progressive brake/aim on L2 and springy throttle/fire on R2.",
    "Тяжёлый напряжённый прицел на L2 и чёткий выстрел на R2.": "Heavy tense aim on L2 and crisp shot break on R2.", "Упор блока/парирования на L2 и весомый удар на R2.": "Block/parry resistance on L2 and weighty strike on R2.", "Чёткая стена парирования на L2 и заряженный удар на R2.": "Crisp parry wall on L2 and charged heavy strike on R2.", "5 режимов ощущений": "5 feel presets", "JSON записи Trigger Lab": "Trigger Lab recording JSON", "Быстрые фильтры модов": "Quick mod filters", "Веб-настройка DS5Dongle (откроется в новой вкладке)": "DS5Dongle web config (opens in new tab)", "DS5Dongle v0.8.0 на GitHub (откроется в новой вкладке)": "DS5Dongle v0.8.0 on GitHub (opens in new tab)",
    "Выбрать ZIP-архив NexusMods": "Choose NexusMods ZIP archive", "Готовый URL для OBS Browser Source": "Ready OBS Browser Source URL", "График Audio-to-Trigger Peak vs EMA и порога": "Audio-to-Trigger Peak vs EMA & threshold chart", "График кривой силы триггеров": "Trigger force curve chart", "Демо курок L2": "Demo trigger L2", "Демо курок R2": "Demo trigger R2", "Диагностика конфликтов ПК": "PC conflict diagnostics", "Журнал событий F8-Wiretap": "F8-Wiretap event log", "Зона загрузки ZIP-архивов NexusMods": "NexusMods ZIP upload dropzone", "Игры и DualSense-моды": "Games & DualSense Mods", "Имя EXE файла игры": "Game EXE filename", "Имя записи": "Recording name", "Индикатор оборотов и тормоза": "RPM & brake gauge",
    "Интерактивная схема DualSense": "Interactive DualSense diagram", "Интерактивный редактор сопротивления триггера по 10 зонам (0..8). Стрелки ←/→ выбирают зону, ↑/↓ или 0–8 задают силу, Ctrl+Z/Y отмена.": "Interactive 10-zone trigger force painter (0..8). Use ←/→ for zone, ↑/↓ or 0–8 for force, Ctrl+Z/Y undo.", "История уведомлений": "Notification stack", "Источник экспорта рецепта": "Recipe export source", "Код настроек из ссылки": "Trigger code from link", "Код настроек курков": "Trigger recipe code", "Код рецепта DSB1:/DSB2:": "DSB1:/DSB2: recipe code", "Конструктор URL для OBS Overlay": "OBS Overlay URL builder",
    "Круговой график калибровки и смещения центра левого и правого стиков": "Left & right stick calibration and center drift circular chart", "Обучение новой игры": "Learn new game", "Осциллограф стерео VCM и BT 0x32": "Stereo VCM & BT 0x32 oscilloscope", "Открыть настроенный OBS HUD (откроется в новой вкладке)": "Open configured OBS HUD (opens in new tab)", "Поиск по установленным играм": "Search installed games", "Превью текущего цвета Lightbar": "Current Lightbar color preview", "Предложение DualSense-мода": "DualSense mod suggestion", "Предпросмотр Zero-PII паспорта контроллера": "Zero-PII controller passport preview", "Пресет A для L2": "Preset A for L2", "Пресет B для R2": "Preset B for R2",
    "Простой режим DS5SenseLink": "DS5SenseLink Simple Mode", "Путь к папке с играми": "Game folder path", "Разделы панели управления": "Control panel sections", "Режим интерфейса": "UI Mode", "Режим ощущений для игры": "Feel preset for game", "Рекомендации Health Lab": "Health Lab recommendations", "Слоты контроллеров P1–P4": "Controller slots P1–P4", "Справка и словарь терминов": "Help & glossary", "Справка управления с дивана": "Couch Mode guide", "Сторона редактора кривой": "Curve editor side", "Схема контроллера DualSense": "DualSense controller diagram", "Уровень системной громкости Windows": "Windows system volume level",
    "Файл резервной копии конфигурации": "Config backup file", "Фильтр библиотеки игр": "Game library filter", "Ход курка L2": "L2 trigger travel", "Ход курка R2": "R2 trigger travel", "Целевой мод для ZIP-архива NexusMods": "Target mod for NexusMods ZIP", "ID профиля (напр. my_fps_v2)": "Profile ID (e.g. my_fps_v2)", "RDR2, GTA, DS5Dongle, иконки…": "RDR2, GTA, DS5Dongle, icons…", "https://github.com/owner/repo/releases или nexusmods.com": "https://github.com/owner/repo/releases or nexusmods.com", "owner/repo или nexus:game/id": "owner/repo or nexus:game/id",
    "Введите CFI-ZCT2W, AK8CFIZCT2 или серийник напр. G523...": "Enter CFI-ZCT2W, AK8CFIZCT2, or serial e.g. G523...", "Вставьте код настроек…": "Paste trigger code…", "Выберите игру выше или введите путь к папке": "Select a game above or enter folder path", "Запишите несколько изменений триггера для экспорта JSON.": "Record trigger changes to export JSON.", "Кратко об установке": "Short install notes", "Мой мод DualSense": "My DualSense Mod", "Нажмите «Экспорт DSB1:/DSB2:» или вставьте код вида DSB1:... / DSB2:...": "Click Export DSB1:/DSB2: or paste a DSB1:... / DSB2:... code", "Название профиля (опц.)": "Profile name (opt.)", "Например: D:\\Games": "e.g. D:\\Games",
    "Поиск по играм и лаунчерам…": "Search games & launchers…", "Пусто = авто-проверка": "Empty = auto-verify", "напр. 0,1,2,3,4,5,6,7,8,8": "e.g. 0,1,2,3,4,5,6,7,8,8", "напр. Silent Hill f": "e.g. Silent Hill f", "напр. Родные курки по USB-C": "e.g. Native USB-C triggers", "Включить или остановить живую аудио-хаптику": "Start or stop live audio-to-haptics", "Включить или остановить живую аудио-хаптику по звуку игры": "Start or stop live game audio-to-haptics", "Вставить чужой код настроек курков": "Paste a shared trigger code", "Скопировать код настроек курков": "Copy trigger recipe code",
    "Диагностика ПК, проверка конфликтов Steam и звука, тест дрейфа стиков (Alt+9)": "PC diagnostics, Steam/audio conflict checks & stick drift test (Alt+9)", "Доступно только при реальном подключении DualSense по Bluetooth": "Available only with a real Bluetooth DualSense connection", "Каталог игр, привязка профилей к .exe и выбор авто-уступки для каждой игры (Alt+5)": "Game catalog, .exe profile bindings & per-game Auto-Yield (Alt+5)", "Локальная связь браузера с программой DS5SenseLink (не геймпад)": "Local browser link to DS5SenseLink service (not controller)",
    "Локальный мост для модов формата DSX (UDP 6969) и журнал входящих пакетов (Alt+7)": "Local DSX mod bridge (UDP 6969) & packet log (Alt+7)", "Нажмите для ручной паузы или возобновления моста": "Click to pause or resume the bridge", "Отменить (Ctrl+Z)": "Undo (Ctrl+Z)", "Повторить (Ctrl+Y)": "Redo (Ctrl+Y)", "Переключить тему (Shift+клик — Авто по системе)": "Toggle theme (Shift+click for system Auto)", "Подключите DualSense для теста отдачи в руках": "Connect DualSense to test haptics in hand", "Поставить мост на паузу или возобновить": "Pause or resume the bridge",
    "Преобразование звука игры в HD-вибрацию DualSense, эквалайзер и фильтр микрофона (Alt+3)": "Game audio to DualSense HD haptics, EQ & mic gate (Alt+3)", "Простая справка и горячие клавиши (?)": "Simple help & hotkeys (?)", "Справка и горячие клавиши (?)": "Help & hotkeys (?)", "Простой режим: автоподстройка под игры и моды в 1 клик": "Simple mode: auto game profiles & 1-click mods", "Расширенный режим: графики курков, эквалайзер, телеметрия и диагностика": "Pro mode: trigger curves, EQ, telemetry & diagnostics",
    "Прямая телеметрия автосимуляторов (Forza, F1, Assetto Corsa, BeamNG): педали и тахометр (Alt+4)": "Live racing sim telemetry (Forza, F1, Assetto Corsa, BeamNG): pedals & RPM (Alt+4)", "Расширенный менеджер модов DualSense: скачивание, проверка SHA-256, установка и откат (Alt+6)": "Advanced DualSense Mod Hub: download, SHA-256 check, install & rollback (Alt+6)", "Ручная настройка сопротивления курков L2/R2 на графике, рисование кривых и запись (Alt+2)": "Manual L2/R2 trigger resistance curves, painter & recorder (Alt+2)", "Советы по выбору кабеля USB-C, адаптера DS5Dongle и совместимости DualSense на ПК (Alt+8)": "USB-C cable, DS5Dongle & PC DualSense compatibility guide (Alt+8)",
    "Состояние геймпада, живая схема кнопок, подсветка, заряд и правила авто-уступки играм (Alt+1)": "Controller status, live diagram, lightbar, battery & Auto-Yield rules (Alt+1)", "Экстренный стоп курков и вибрации (Alt+0 / Shift+Esc)": "Emergency stop triggers & rumble (Alt+0 / Shift+Esc)", "Недоступно в режиме ожидания: подключите DualSense": "Unavailable in Standby: connect DualSense", "Мост поставлен на паузу.": "Bridge paused.", "Работа моста возобновлена.": "Bridge resumed.", "Точно очистить?": "Confirm clear?", "Точно откатить все моды?": "Confirm rollback all?", "Подтвердить?": "Confirm?",
    "Норма": "Normal", "Пауза": "Paused", "Ручник": "Handbrake", "Перекл.": "Shift", "Игры не найдены (запустите скан)": "No games found (run scan)", "Установленные игры из каталога не найдены (или находятся в нестандартных папках).": "No catalog games found (or installed in custom folders).", "Активен демо-режим; подключите DualSense для тактильной проверки": "Demo mode active; connect DualSense for tactile testing", "Выбрать .zip": "Choose .zip", "Файл не выбран": "No file chosen", "Поиск по .exe или названию…": "Filter by .exe or title…", "Поиск запущенного процесса": "Search running process", "Совпадений не найдено.": "No matches found.", "Подходящих запущенных игровых процессов не обнаружено.": "No suitable running game processes found.", "Запущенных игр не найдено.": "No running games found.", "— Сила F0..F8 по зонам Z0..Z9": "— Force F0..F8 across zones Z0..Z9", "VCM L ↑ · VCM R ↓ (4с) · BT 0x32": "VCM L ↑ · VCM R ↓ (4s) · BT 0x32", "DSX UDP-сервер выключен (--udp-port 0 или порт занят). Перезапустите DS5SenseLink с активным UDP-портом, чтобы включить тесты.": "DSX UDP server is off (--udp-port 0 or port busy). Restart DS5SenseLink with an active UDP port to enable tests.", "Слой: Авто": "Source: Auto", "Слой: Шутер": "Source: FPS", "Слой: Гонки": "Source: Race", "Слой: Сюжет": "Source: Story", "Слой: Эко": "Source: Eco", "Тема: Авто (ОС) — нажмите для переключения": "Theme: Auto (OS) — click to switch",
    "✓ BDM-060 (CFI-ZCT2W, AK8CFIZCT2) — Рекомендуемая ревизия #1 (12–15 ч, DS5Dongle v0.8.0 OK)": "✓ BDM-060 (CFI-ZCT2W, AK8CFIZCT2) — Recommended #1 revision (12–15 h, DS5Dongle v0.8.0 OK)", "✓ BDM-050 (CFI-ZCT1W, AK8CFIZCT1B) — Отличный запасной вариант (8–12 ч)": "✓ BDM-050 (CFI-ZCT1W, AK8CFIZCT1B) — Great fallback option (8–12 h)", "○ BDM-040 (CFI-ZCT1W, AK8CFIZCT1B) — Допустимо, усиленные триггеры (7–10 ч)": "○ BDM-040 (CFI-ZCT1W, AK8CFIZCT1B) — Acceptable, reinforced triggers (7–10 h)", "○ BDM-030 (CFI-ZCT1W, AK8CFIZCT1A) — Допустимо, усиленные триггеры (7–10 ч)": "○ BDM-030 (CFI-ZCT1W, AK8CFIZCT1A) — Acceptable, reinforced triggers (7–10 h)", "✕ BDM-020 (CFI-ZCT1W, AK8CFIZCT1A) — Избегать (слабые пружины, ранний дрифт)": "✕ BDM-020 (CFI-ZCT1W, AK8CFIZCT1A) — Avoid (weak springs, early drift)", "✕ BDM-010 (CFI-ZCT1W, AK8CFIZCT1) — Избегать (первая ревизия, слабые пружины, ранний дрифт)": "✕ BDM-010 (CFI-ZCT1W, AK8CFIZCT1) — Avoid (first revision, weak springs, early drift)", "⚠ DualSense Edge (CFI-ZCP1, AK8CFIZCP1) — 5–6 ч батарея, открытые баги DS5Dongle (#269/#285/#292)": "⚠ DualSense Edge (CFI-ZCP1, AK8CFIZCP1) — 5–6 h battery, open DS5Dongle bugs (#269/#285/#292)", "✓ FCC AK8CFIZCT1B = BDM-040 / BDM-050 (CFI-ZCT1W) — уточните по 2-му символу серийника ('4' или '5')": "✓ FCC AK8CFIZCT1B = BDM-040 / BDM-050 (CFI-ZCT1W) — check 2nd serial char ('4' or '5')", "○ FCC AK8CFIZCT1A = BDM-020 / BDM-030 (CFI-ZCT1W) — уточните по 2-му символу серийника ('2' — избегать, '3' — допустимо)": "○ FCC AK8CFIZCT1A = BDM-020 / BDM-030 (CFI-ZCT1W) — check 2nd serial char ('2' = avoid, '3' = acceptable)", "✕ FCC AK8CFIZCT1 (без суффикса A/B) = BDM-010 (CFI-ZCT1W) — Избегать (ранняя ревизия)": "✕ FCC AK8CFIZCT1 (no A/B suffix) = BDM-010 (CFI-ZCT1W) — Avoid (early revision)", "○ Модель CFI-ZCT1W (BDM-010..050) — введите FCC ID (AK8CFIZCT1/1A/1B) или серийный номер (2-й символ 1–5)": "○ Model CFI-ZCT1W (BDM-010..050) — enter FCC ID (AK8CFIZCT1/1A/1B) or serial (2nd char 1–5)", "Укажите модель (CFI-ZCT2W / BDM-050), FCC ID (AK8CFIZCT1B/2) или серийный номер (напр. G523…)": "Enter model (CFI-ZCT2W / BDM-050), FCC ID (AK8CFIZCT1B/2), or serial (e.g. G523…)",
    "Своя папка": "Custom Folder", "ПК": "PC", "✨ Есть DualSense-мод": "✨ DualSense Mod Available", "🛡 Подготовить к онлайну": "🛡 Prepare for Online", "Готово к автоподстройке": "Ready for auto-adapt", "Авто-уступка игре (для прямого мода DualSense)": "Auto-Yield to game (for direct DualSense mod)", "Эмулятор (гироскоп + курки)": "Emulator (Gyro + Triggers)", "Вестерн (RDR2)": "Western (RDR2)", "Авто · Вестерн (RDR2)": "Auto · Western (RDR2)", "Хоррор": "Survival Horror", "Авто · Хоррор": "Auto · Survival Horror", "Авто · Лук и приключения": "Auto · Bow & Adventure", "Стелс и экшен": "Stealth & Action", "Авто · Стелс и экшен": "Auto · Stealth & Action", "Ближний бой": "Melee Combat", "Авто · Ближний бой": "Auto · Melee Combat", "Экшен / RPG": "Action / RPG", "Авто · Экшен / RPG": "Auto · Action / RPG",
    "Включён авто-профиль «Вестерн (RDR2)» — револьверы, лук и лассо подстраиваются сами.": "Auto-profile \"Western (RDR2)\" enabled — revolvers, bow & lasso adapt automatically.", "DS5SenseLink сам подстраивает курки и вибрацию под эту игру": "DS5SenseLink automatically tunes triggers & haptics for this game", "У игры есть своя поддержка DualSense по USB: при запуске мост сам уступит ей геймпад (авто-уступка), чтобы не было конфликтов": "Native USB DualSense support: the bridge automatically yields on launch to avoid conflicts", "Передаёт в эмулятор движения гироскопа и сопротивление курков": "Streams gyroscope motion & trigger resistance to the emulator", "Встроенная автоподстройка уже работает сама. Скопируйте команду, если хотите переключать режим из Playnite или bat-скрипта.": "Built-in auto-adapt already works automatically. Copy this command to switch presets from Playnite or a batch script.",
    "🆕 Обнаружена новая игра": "🆕 New Game Detected", "Выберите тип игры в 1 клик — DS5SenseLink запомнит её для автонастройки.": "Choose game type in 1 click — DS5SenseLink will remember it for auto-adapt.", "🎮 Родной DualSense (USB)": "🎮 Native DualSense (USB)", "✕ Не игра": "✕ Not a Game", "✨ Доступен DualSense-мод": "✨ DualSense Mod Available", "Базовый профиль уже активен. Можно установить проверенный мод для полных эффектов в игре:": "Base profile is already active. You can install a verified mod for full in-game effects:", "Установить в 1 клик (SHA-256)": "1-Click Install (SHA-256)", "Не напоминать": "Don't Remind", "Открыть GitHub ↗": "Open GitHub ↗", "GitHub (вручную) ↗": "GitHub (Manual) ↗", "Установить (SHA-256)": "Install (SHA-256)", "📁 Выбрать .zip": "📁 Choose .zip", "Восстановить": "Repair", "Установить": "Install", "Обновление": "Update",
    "SHA-256 вычислен": "SHA-256 computed", "✓ Файлы целы": "✓ Files Intact", "⚠ Бэкап повреждён": "⚠ Backup Corrupt", "⚠ Бэкап повреждён — проверьте файлы игры в Steam/Epic": "⚠ Backup corrupt — verify game files in Steam/Epic", "⚠ Требуется проверка файлов": "⚠ File verification required", "Резервная копия повреждена — выполните проверку целостности файлов игры в Steam или Epic Games перед входом в Online.": "Backup is corrupt — verify game file integrity in Steam or Epic Games before entering Online.", "⚠ Включён Steam Input — отключите в свойствах игры, чтобы заработали родные курки.": "⚠ Steam Input is enabled — disable it in game properties for native triggers.", "Скопировать steam:// ссылку": "Copy steam:// link", "По фильтру ничего не найдено.": "No games match the current filter.", "Что добавляет:": "What it adds:", "Сводка отзывов и нюансы:": "Community summary & notes:", "Подключение:": "Connection:", "В паре с:": "Pair with:", "Что добавляет и отзывы игроков": "What it adds & player feedback", "Требует:": "Requires:", "Зависимости мода": "Mod dependencies", "Ставить отдельно не нужно, если выбранный DualSense-мод их не требует — смотрите блок «Требует» на карточке мода.": "No need to install separately unless your chosen DualSense mod lists it under Requires.", "папка игры": "game folder",
    "курки оружия": "weapon triggers", "нативная вибрация USB": "native USB haptics", "авто-уступка игре (без конфликтов)": "auto-yield to game (zero conflicts)", "адаптивные курки": "adaptive triggers", "работает через встроенный мост": "works via built-in bridge", "иконки кнопок PlayStation": "PlayStation button icons", "телеметрия тормоза и газа": "brake & throttle telemetry", "вибрация дороги": "road vibration", "служебный загрузчик модов": "helper mod loader", "помощник для DualSense": "DualSense helper", "снижает просадки FPS": "reduces FPS drops", "стабильная вибрация без отвалов": "stable haptics without drops", "вибрация DualSense": "DualSense haptics", "иконки PlayStation": "PlayStation icons",
    "Код настроек": "Recipe code", "Команда для Playnite / скрипта": "Playnite / script command", "Параметры звука Windows": "Windows Sound settings", "Свойства игры Steam": "Steam game properties", "Ссылка Steam": "Steam link", "Проверка целостности Steam": "Steam file verification", "📜 Лицензии": "📜 Licenses", "Открыть /api/legal/notices ↗": "Open /api/legal/notices ↗", "Лицензии и уведомления OSS": "OSS Licenses & Notices", "📜 Лицензия проекта и уведомления сторонних библиотек (LICENSE / NOTICE / THIRD_PARTY_LICENSES)": "📜 Project License & Third-Party Notices (LICENSE / NOTICE / THIRD_PARTY_LICENSES)", "Тексты лицензий (LICENSE / NOTICE / THIRD_PARTY_LICENSES.txt) недоступны.": "License texts (LICENSE / NOTICE / THIRD_PARTY_LICENSES.txt) unavailable.", "Загрузка лицензий…": "Loading licenses…",
    "Библиотека игр и состояние модов обновлены.": "Game library & mod status refreshed.", "Настройки курков из кода успешно применены!": "Trigger settings from recipe applied!", "Код настроек должен начинаться с префикса DSB1: или DSB2:": "Recipe code must start with DSB1: or DSB2:", "Пакет диагностики dualsense-support-bundle.json (Zero-PII) сохранён.": "Support bundle dualsense-support-bundle.json (Zero-PII) saved.", "Включена автоматическая тема по настройкам Windows.": "Automatic OS theme enabled.", "Напоминание о моде скрыто для этой игры.": "Mod reminder hidden for this game.", "Локальная папка игр добавлена.": "Local game folder added.", "Папка удалена из сканирования.": "Folder removed from scanning.", "Откатить мод?": "Rollback mod?", "Откатить все моды?": "Rollback all mods?", "Удалить свою игру?": "Delete custom game?", "Удалить папку из сканирования?": "Remove folder from scan?", "Профиль по умолчанию сброшен.": "Default profile reset.",
    "Разное усилие на курке R2 для револьверов, винтовок, дробовиков и тугого натяжения лука": "Per-weapon R2 trigger resistance for revolvers, rifles, shotguns & tight bow draw", "Натяжение лассо, отдача при стрельбе и ощутимые удары в рукопашных драках": "Lasso tension, gunfire recoil & tactile punches in melee brawls", "Вибрация копыт коня, езды в повозке, погоды и сердцебиения при низком здоровье": "Haptics for horse hooves, wagon rides, weather & low-health heartbeat", "Меняет все подсказки кнопок в меню и бою на аккуратные иконки PlayStation (✕/○/□/△)": "Replaces all menu & combat prompts with crisp PlayStation icons (✕/○/□/△)", "Не влияет на производительность и не конфликтует с мостом": "Zero performance impact and no bridge conflicts", "Полностью совместим с модами курков OldKrab и RDR2 DSX Rumble": "Fully compatible with OldKrab and RDR2 DSX Rumble trigger mods",
    "Сопротивление курков при стрельбе из разного оружия": "Weapon-specific adaptive trigger resistance", "Усиленная вибрация при стрельбе, скачке на коне и столкновениях": "Enhanced vibration for shooting, horseback riding & impacts", "Настройка силы эффектов прямо в игре через встроенное меню по клавише F11": "Tune effect strength in-game via built-in F11 menu", "Работает через встроенный мост программы — проще переживает патчи игры": "Works via the built-in bridge — survives game patches more easily", "Отдельные настраиваемые кривые сопротивления курков для каждого типа оружия": "Custom adaptive trigger curves per weapon class", "Усиленное ощущение переключения передач, газа и тормоза в автомобилях": "Enhanced gear shift, throttle & brake feel in vehicles", "Работает через встроенный мост программы — даже по Bluetooth": "Works via the built-in bridge — even over Bluetooth", "Безопасный локальный импорт .zip с резервной копией и откатом в 1 клик": "Safe local .zip import with backup & 1-click rollback",
    "Адаптивные курки для огнестрельного оружия, лука и прицеливания": "Adaptive triggers for firearms, bow & aiming", "Упругое сопротивление педалей газа и тормоза при вождении": "Springy throttle & brake pedal resistance while driving", "Гибкая настройка эффектов в игре через меню NativeUI": "In-game effect tuning via NativeUI menu", "Работает через встроенный мост программы без платных приложений": "Works via the built-in bridge with no paid apps", "Отдельные профили нажатия курков для пистолетов, автоматов, снайперских винтовок и дробовиков": "Dedicated trigger profiles for pistols, rifles, snipers & shotguns", "Подсветка геймпада меняется под цвет Майкла, Франклина, Тревора и мигает при погоне полиции": "Lightbar matches Michael, Franklin & Trevor and flashes during police chases", "Встроенное меню настроек внутри игры по клавише F10": "Built-in in-game settings menu on F10",
    "Собственное ощущение на курке R2 для всех форм оружия: «Захват», «Осколок», «Вращение», «Пробой», «Заряд» и «Всплеск»": "Unique R2 trigger feel for all Service Weapon forms: Grip, Shatter, Spin, Pierce, Charge & Surge", "Чёткий щелчок спуска и ощущение пустой обоймы при разряженном оружии": "Crisp trigger break and empty-clip click when out of ammo", "Отдельные профили сопротивления курка R2 для плазменного резака, импульсной винтовки, труборезов и другого оружия": "Dedicated R2 trigger profiles for Plasma Cutter, Pulse Rifle, Ripper & more", "Ощутимый «пустой щелчок» курка, когда в обойме закончились патроны": "Tactile empty-clip click when ammo runs out", "Разная тяжесть спуска для дробовика, супердробовика, пулемёта, рельсотрона и BFG": "Distinct trigger weight for Shotgun, Super Shotgun, Chaingun, Gauss Cannon & BFG", "Отдельные ощущения на курках для модификаций и альтернативных режимов стрельбы": "Distinct trigger feel for weapon mods & alt-fire modes",
    "Нарастающее натяжение тетивы на курке при стрельбе из лука и арбалета": "Progressive bowstring & crossbow draw tension on trigger", "Отдельное ощущение при зарядке заклинаний и удержании блока щитом": "Distinct trigger feel while charging spells & holding shield block", "Адаптивные курки для лука, магии и ближнего боя в Skyrim SE": "Adaptive triggers for bow, magic & melee in Skyrim SE", "Адаптивные курки для огнестрельного и энергетического оружия Fallout 4": "Adaptive triggers for ballistic & energy weapons in Fallout 4", "Удерживает родную хаптику, курки и динамик геймпада активными всю игровую сессию": "Keeps native DualSense haptics, triggers & speaker active all session", "Убирает баг порта, из-за которого приходилось шевелить мышью или сворачивать игру": "Fixes the PC port bug that forced mouse nudges or alt-tabbing", "Не изменяет файлы игры и полностью безопасна для сохранений": "Does not modify game files and is completely save-safe",
    "Реалистичная пульсация ABS на левом курке (L2) при блокировке колёс": "Realistic ABS pulse on L2 during wheel lockup", "Сопротивление и дрожь пробуксовки на правом курке (R2) при разгоне": "Wheelspin resistance & rumble on R2 under acceleration", "Тонкая настройка кривых педалей и дорожной отдачи под свой стиль вождения": "Fine-tune pedal curves & road feedback to your driving style", "Не трогает файлы игры — безопасно для онлайна, работает по Data Out телеметрии": "Never touches game files — online-safe via Data Out telemetry", "Улучшенная помощь в рулении с геймпада и гироскопом в Assetto Corsa": "Improved gamepad & gyro steering assist in Assetto Corsa", "Прогрессивные курки газа и тормоза с пульсацией ABS и отсечкой оборотов": "Progressive throttle & brake triggers with ABS pulse & rev limiter", "Вибрация двигателя, поребриков, пробуксовки и неровностей трассы": "Engine, curb, wheelspin & track surface haptics",
    "Полная родная 4-канальная вибрация и курки Sony без провода — ПК видит геймпад как подключённый по USB": "Full wireless Sony 4-ch HD haptics & triggers — PC sees a native USB DualSense", "Поддерживает свежие ревизии DualSense (включая CFI-ZCT2W / BDM-060) и DualSense Edge": "Supports latest DualSense revisions (incl. CFI-ZCT2W / BDM-060) & DualSense Edge", "Работает в играх с жёсткими античитами без установки драйверов в Windows": "Works in strict anti-cheat games with zero Windows drivers", "Простая прошивка копированием одного файла .uf2 на плату": "Simple flashing by copying one .uf2 file onto the board", "Подгружает .asi-плагины и скрипты при запуске игры": "Loads .asi plugins and scripts on game launch", "Открытый проект ThirteenAG с высокой репутацией в сообществе": "Trusted open-source ThirteenAG community loader", "Требуется для dualsense4GTA5, DualSenseV и RDR2 DSX Rumble": "Required for dualsense4GTA5, DualSenseV & RDR2 DSX Rumble", "Поддерживает Skyrim Special Edition и Anniversary Edition": "Supports Skyrim Special Edition & Anniversary Edition",
    "Открытый код (MIT) и безопасная установка из .zip с откатом": "Open-source (MIT) with safe .zip install & rollback", "Открытый код (MIT) и установка из .zip с откатом в 1 клик": "Open-source (MIT) with 1-click rollback .zip install", "Открытый исходный код (MIT) и простой мастер установки": "Open-source (MIT) with simple installer wizard", "Открытый исходный код (MIT) и понятный мастер установки": "Open-source (MIT) with straightforward installer wizard", "Открытый исходный код (MIT) от автора популярного мода для Control": "Open-source (MIT) by the author of the popular Control mod", "Прямое управление геймпадом без лишних программ в фоне": "Direct controller access without extra background apps", "Прямая работа с геймпадом без сторонних платных приложений": "Direct controller support without paid third-party apps", "Работает автономно без сторонних программ-посредников": "Runs standalone without third-party middleware", "Работает через встроенный мост DS5SenseLink": "Works via the built-in DS5SenseLink bridge",
    "Работает тихо в фоне с минимальной нагрузкой на систему": "Runs quietly in the background with minimal overhead", "Не изменяет файлы игры — запускается как внешнее приложение": "Does not modify game files — runs as an external app", "USB HD-вибрация выстрелов и окружения без сторонних эмуляторов": "USB HD haptics for gunshots & environment without emulators", "Детальная HD-вибрация по USB и динамическая подсветка геймпада": "Detailed USB HD haptics & dynamic controller lightbar", "Динамическая подсветка геймпада под игровые события": "Dynamic controller lightbar synced to game events", "Работает напрямую с InputNext без платных приложений": "Works directly with InputNext without paid apps", "Позволяет запускать C#-моды внутри GTA V (Legacy)": "Enables C# script mods in GTA V (Legacy)", "Позволяет запускать сторонние C#-моды внутри Red Dead Redemption 2": "Enables third-party C# script mods in Red Dead Redemption 2", "Необходим для работы dualsense4GTA5 и DualSenseV": "Required for dualsense4GTA5 & DualSenseV",
    "Для OldKrab и RDR2 DSX Rumble v1.8.2 (чистый C++ .asi) не требуется": "Not needed for OldKrab or RDR2 DSX Rumble v1.8.2 (pure C++ .asi)", "Для DualSense-модов каталога отдельно не требуется (DualSenseV вшивает её сам)": "Not needed separately for catalog DualSense mods (bundled in DualSenseV)", "Проверенная временем открытая библиотека сообщества (Zlib)": "Battle-tested open-source community library (Zlib)", "Открытая и лёгкая библиотека (MIT)": "Lightweight open-source library (MIT)", "Полностью открытый исходный код под лицензией MIT": "Fully open-source under the MIT license", "Полностью бесплатный открытый проект без подписок": "Completely free open-source project without subscriptions", "Отображает удобные меню настроек сторонних C#-модов прямо поверх игры": "Renders in-game menus for third-party C# mods", "Удобная панель настроек прямо внутри игры": "Convenient in-game settings overlay", "Поддерживает современные версии скриптовых модов RDR2": "Supports modern RDR2 script mods", "Поддержка подключения как по USB, так и по Bluetooth": "Supports both USB and Bluetooth connections",
    "Передача адаптивных курков, HD-вибрации по USB и подсветки геймпада": "Adaptive triggers, USB HD haptics & lightbar output", "Прямая поддержка DualSense и DualSense Edge без программ-эмуляторов": "Native DualSense & DualSense Edge support without emulators", "Контроль целостности файлов по списку SHA256SUMS": "File integrity verification via SHA256SUMS", "Подсветка геймпада реагирует на здоровье, розыск и события в мире": "Lightbar reacts to health, wanted level & world events", "Базовый агент управления курками DualSense для ПК": "Core DualSense PC adaptive trigger agent", "Поддержка клиент-серверных профилей для разработчиков и энтузиастов": "Client-server profile support for developers & enthusiasts", "Гибкие профили настроек в текстовых файлах TOML": "Flexible TOML text configuration profiles", "Отдельный открытый мост (MIT) для экспериментов с вибрацией и курками": "Standalone open-source bridge (MIT) for haptics & trigger experiments", "Графическая оболочка на Windows для настройки адаптера Pico 2 W": "Windows GUI for configuring the Pico 2 W adapter",
    "Гибкая настройка мёртвых зон, подсветки, звука и уровня заряда": "Customizable deadzones, lightbar, audio & battery settings", "Частые обновления с поддержкой кнопки микрофона и режимов совместимости": "Frequent updates with mic button & compatibility mode support", "Эмуляция геймпада Xbox 360 и DualShock 4 для старых игр": "Xbox 360 & DualShock 4 emulation for older games", "Настройка тачпада как мыши, гироскопа и пользовательских курков": "Touchpad-as-mouse, gyro & custom trigger controls",
  };

  const EN_RX = [
    [/^WS:\s*подключено$/i, "WS: Connected"], [/^WS:\s*подключение…$/i, "WS: Connecting…"], [/^WS:\s*переподключение…$/i, "WS: Reconnecting…"],
    [/^Игра:\s*(.+?)\s*·\s*Игра сама управляет DualSense(.*)$/i, "Game: $1 · Native DualSense$2"], [/^Игра:\s*Рабочий стол\s*·\s*Мост активен$/i, "Game: Desktop · Bridge active"], [/^Игра:\s*(.+?)\s*·\s*Мост активен$/i, "Game: $1 · Bridge active"],
    [/^Игра:\s*(.+?)\s*·\s*Пауза(.*)$/i, "Game: $1 · Paused$2"], [/^Игра:\s*(.+?)\s*·\s*Уступка(.*)$/i, "Game: $1 · Yield$2"], [/^Ожидание:\s*(.+)$/i, "Standby: $1"], [/^L2:\s*Свободен$/i, "L2: Free"], [/^R2:\s*Свободен$/i, "R2: Free"],
    [/^(L2|R2):\s*Выкл\s*·\s*Свободен\s*\((S\d+)\)$/i, "$1: Off · Free ($2)"], [/^(\d+)\s*мин$/i, "$1 min"], [/^Idle:\s*([0-9.]+)\s*с$/i, "Idle: $1 s"], [/^BT\s*≤(\d+)\s*Гц$/i, "BT ≤$1 Hz"],
    [/^Пульт:\s*ВЫКЛ\s*\(Opt-in\)\s*·\s*Действий:\s*(\d+)$/i, "Couch: OFF (Opt-in) · Actions: $1"], [/^Режим:\s*Статический\s*·\s*Кадров:\s*(\d+)$/i, "Mode: Static · Frames: $1"], [/^([−-]?[0-9.]+)\s*дБ$/i, "$1 dB"], [/^Gate:\s*Closed\s*\(([−-]?[0-9.]+)\s*дБ\)$/i, "Gate: Closed ($1 dB)"],
    [/^([0-9.]+)\s*км\/ч$/i, "$1 km/h"], [/^P\s*([0-9.-]+)\s*·\s*Y\s*([0-9.-]+)\s*·\s*R\s*([0-9.-]+)\s*°\/с$/i, "P $1 · Y $2 · R $3 °/s"], [/^Выбрано:\s*(\d+)(?:\s*\(показано:\s*(\d+)\))?$/i, "Selected: $1"], [/^Актуальная\s*·\s*(.+)$/i, "Latest · $1"],
    [/^Рекомендуемый размер OBS Browser Source:\s*(.+)$/i, (_m, r) => `Recommended OBS Browser Source size: ${r.replace("Низкая прозрачность (≤25%): проверьте читаемость и контраст поверх яркого видео.", "Low opacity (≤25%): check readability and contrast over bright video.")}`], [/^Установлен драйвер usbip2_ude:\s*(.+?)\.\s*Старше актуальной версии\s*(.+)\.$/i, "usbip2_ude driver $1 installed. Older than latest $2."],
    [/^Цель:\s*ПК на Windows 10 \/ 11.*Рекомендуем\s*([A-Z0-9-]+)\s*\(([^)]+)\):.*$/i, "Target: Windows 10/11 PC (USB-C, DS5Dongle or Bluetooth; port :3240 isolated, non-CNVi safe). Recommended $1 ($2): 12–15 h battery, reinforced triggers, full DS5Dongle v0.8.0 support."],
    [/^Вкладки Pro:\s*(.+)$/i, "Pro tabs: $1"], [/^Экстренный стоп:\s*(.+)$/i, "Emergency stop: $1"], [/^Справка:\s*(.+)$/i, "Help: $1"],
    [/^Связь:\s*(.+)$/i, "Link: $1"], [/^Мост:\s*Активен$/i, "Bridge: Active"], [/^Мост:\s*Пауза$/i, "Bridge: Paused"], [/^Мост:\s*Ожидание$/i, "Bridge: Standby"], [/^Уступка:\s*(.+)$/i, "Yield: $1"],
    [/^Слой:\s*По умолчанию$/i, "Source: Default"], [/^Слой:\s*Ручной(.*)$/i, "Source: Manual$1"], [/^Слой:\s*Профиль игры(.*)$/i, "Source: Game Profile$1"], [/^Слой:\s*Мод DSX(.*)$/i, "Source: DSX Mod$1"], [/^Слой:\s*Телеметрия(.*)$/i, "Source: Telemetry$1"], [/^Слой:\s*(.+)$/i, "Source: $1"],
    [/^Батарея:\s*(.+)$/i, "Battery: $1"], [/^Режим:\s*Авто$/i, "Mode: Auto"], [/^Режим:\s*Шутер$/i, "Mode: FPS"], [/^Режим:\s*Гонки$/i, "Mode: Race"], [/^Режим:\s*Сюжет$/i, "Mode: Story"], [/^Режим:\s*Эко$/i, "Mode: Eco"],
    [/^Игр:\s*(\d+)$/i, "Games: $1"], [/^Процесс:\s*(.+)$/i, "Process: $1"], [/^Подключено:\s*(.+)$/i, "Connected: $1"], [/^Простой:\s*(.+)$/i, (_m, r) => `Idle: ${r.replace(/(\d+)\s*ч(?=$|\s)/g, "$1h").replace(/(\d+)\s*(?:мин|м)(?=$|\s)/g, "$1m").replace(/([0-9.]+)\s*с(?=$|\s)/g, "$1s")}`], [/^Катушки курков:\s*Активны$/i, "Trigger Coils: Active"],
    [/^Катушки курков:\s*Док-сон$/i, "Trigger Coils: Dock Sleep"], [/^Катушки курков:\s*(.+)$/i, "Trigger Coils: Disarmed"], [/^Эко-режим:\s*Активен$/i, "Eco-Throttle: Active"], [/^Эко-режим:\s*Обычный$/i, "Eco-Throttle: Normal"],
    [/^Автовыкл\.\s*BT:\s*Выкл$/i, "BT Auto-Off: Off"], [/^Автовыкл\.\s*BT:\s*(\d+)\s*мин$/i, "BT Auto-Off: $1 min"], [/^Дрейф\s+([0-9.]+)%\s*·\s*Ош\.\s+([0-9.]+)%\s*·\s*Отскок\s+(\d+)$/i, "Drift $1% · Err $2% · Snap $3"],
    [/^✓\s*Пройденные проверки\s*\((\d+)\)$/i, "✓ Passed checks ($1)"], [/^Рекомендация:\s*(.+)$/i, "Recommendation: $1"], [/^Активный мост\s*\((.+)\)$/i, "Active Bridge ($1)"], [/^Ожидание DualSense$/i, "Waiting for DualSense"],
    [/^Профиль:\s*(.+)$/i, "Profile: $1"], [/^Телеметрия:\s*(.+)$/i, "Telemetry: $1"], [/^Звук:\s*Вкл$/i, "Audio: On"], [/^Звук:\s*Выкл$/i, "Audio: Muted"], [/^Звук:\s*—$/i, "Audio: —"],
    [/^Микрофон:\s*Вкл$/i, "Mic: On"], [/^Микрофон:\s*Выкл$/i, "Mic: Muted"], [/^Микрофон:\s*—$/i, "Mic: —"], [/^Слот\s+(.+)$/i, "Slot $1"], [/^Стопор\s+(L2|R2):\s*(.+)$/i, "$1 Stop: $2"],
    [/^Лепесток\s+(L|R)$/i, "Paddle-$1"], [/^DSU\s*:(\d+)\s*активен$/i, "DSU :$1 Active"], [/^UDP\s*:(\d+)\s*активен$/i, "UDP :$1 Active"], [/^UDP\s*:(\d+)\s*·\s*Sticky$/i, "UDP :$1 · Sticky"], [/^UDP\s*выкл$/i, "UDP Disabled"],
    [/^DSX UDP TTL обновлён:\s*(\S+)\s*с\.$/i, "DSX UDP TTL updated: $1 s."], [/^(\d+(?:\.\d+)?)\s*с\s*\(CLI\)$/i, "$1 s (CLI)"], [/^⚠\s*Внимание\s*\((\d+)\)$/i, "⚠ Attention ($1)"],
    [/^Шумодав:\s*открыт$/i, "Gate: OPEN"], [/^Шумодав:\s*закрыт\s*\((.+)\)$/i, (_m, r) => `Gate: Closed (${r.replace(/дБ/g, "dB")})`], [/^Проверено в\s+(\d{2}:\d{2}:\d{2})$/i, "Checked at $1"],
    [/^([0-9–-]+)\s*ч\s*·\s*(.+)$/i, (_m, h, rest) => `${h} h · ${translateTextToEn(rest)}`], [/^База:\s*встроенная\s*·\s*\+(\d+)\s*игр\s*\/\s*\+(\d+)\s*модов$/i, "Catalog: Built-in · +$1 games / +$2 mods"],
    [/^S\/N:\s*<скрыто>$/i, "S/N: <redacted>"], [/^([0-9.]+)\s*Гц$/i, "$1 Hz"], [/^([0-9.]+)\s*\/\s*([0-9.]+)\s*\/\s*([0-9.]+)\s*мс$/i, "$1 / $2 / $3 ms"], [/^([0-9.]+)\s*мс$/i, "$1 ms"],
    [/^Mute \+ Options \(1\.5с\)$/i, "Mute + Options (1.5s)"], [/^D-Pad \/ Стик · (.+)$/i, "D-Pad / Stick · $1"],
    [/^(.+?)\s*—\s*Релиз GitHub \(откроется в новой вкладке\)$/i, "$1 — GitHub Release (opens in new tab)"], [/^(.+?)\s*—\s*Открыть NexusMods \(откроется в новой вкладке\)$/i, "$1 — Open NexusMods (opens in new tab)"], [/^(.+?)\s*\(откроется в новой вкладке\)$/i, (_m, r) => `${translateTextToEn(r)} (opens in new tab)`],
    [/^(Активировать|Клонировать|Удалить|Откатить|Сбросить|Восстановить|Обновить|Установить \(SHA-256\)|📁 Выбрать \.zip|🛡 Подготовить к онлайну|Выбрать в Mod Hub|GitHub \(вручную\) ↗)\s*—\s*(.+)$/i, (_m, v, rest) => `${own(EN_EXACT, v) || v} — ${translateTextToEn(rest)}`],
    [/^Переключить на (светлую|тёмную) тему$/i, (_m, t) => `Switch to ${t === "светлую" ? "light" : "dark"} theme`], [/^Применить режим «(.+)»$/i, (_m, p) => `Apply "${translateTextToEn(p)}" mode`], [/^Установит вместе с зависимостями:\s*(.+)$/i, "Installs with dependencies: $1"],
    [/^DualSense-моды\s*\((\d+)\)(\s*·\s*⚠\s*проверьте файлы)?$/i, (_m, n, w) => `DualSense Mods (${n})${w ? " · ⚠ check files" : ""}`], [/^Вспомогательные загрузчики\s*\((\d+)\)$/i, "Helper Loaders ($1)"], [/^🔧\s*Вспомогательные загрузчики\s*\((\d+)\)\s*—\s*нужны только для отдельных модов$/i, "🔧 Helper Loaders ($1) — only needed by specific mods"],
    [/^Установлен:\s*(.+)$/i, "Installed: $1"], [/^Игра:\s*(.+?)\s*·\s*файлов:\s*(\d+)(?:,\s*бэкапов:\s*(\d+))?\.?$/i, (_m, g, f, b) => `Game: ${g === "папка игры" ? "game folder" : g} · files: ${f}${b ? `, backups: ${b}` : ""}.`], [/^(SHA-256:\s*[a-f0-9]+)\s*·\s*Ручной запуск\/прошивка пользователем$/i, "$1 · Manual launch/flash by user"],
    [/^⚠\s*После патча пропало:\s*(\d+)$/i, "⚠ Missing after patch: $1"], [/^⚠\s*Пропало файлов:\s*(\d+)$/i, "⚠ Missing files: $1"], [/^(.+?)\s*\(нужно установить\)$/i, "$1 (install required)"], [/^✨\s*Доступен DualSense-мод:\s*(.+)$/i, "✨ DualSense Mod Available: $1"],
    [/^Обнаружена нераспознанная игра\s+(.+?)\.\s*Выберите режим в 1 клик:$/i, "Unrecognized game $1 detected. Choose a mode in 1 click:"], [/^✓\s*(.+)$/, (_m, p) => { const tr = translateTextToEn(p); return tr !== p ? `✓ ${tr}` : _m; }],
    [/^(.+?):\s*скопировано в буфер обмена\.$/i, (_m, l) => `${translateTextToEn(l)}: copied to clipboard.`], [/^(Код настроек|Команда для Playnite \/ скрипта|Параметры звука Windows|Свойства игры Steam|Ссылка Steam|Проверка целостности Steam):\s*(.+)$/i, (_m, l, r) => `${translateTextToEn(l)}: ${r}`],
    [/^Применён режим «(.+)» для (.+)\.$/i, (_m, p, g) => `Applied "${translateTextToEn(p)}" mode for ${g}.`], [/^Включён авто-профиль «(.+)» для (.+) — курки подстраиваются автоматически\.$/i, (_m, p, g) => `Auto-profile "${translateTextToEn(p)}" enabled for ${g} — triggers adapt automatically.`],
    [/^Запомнили (.+) → (.+)\.$/i, "Remembered $1 → $2."], [/^Авто-уступка прямому моду для «(.+)» (включена|отключена)\.$/i, (_m, g, s) => `Direct-mod Auto-Yield for "${g}" ${s === "включена" ? "enabled" : "disabled"}.`], [/^(Установлено|Обновлено):\s*(.+?)(\s*\(Авто-уступка игре включена\))?\.$/i, (_m, a, id, y) => `${a === "Обновлено" ? "Updated" : "Installed"}: ${id}${y ? " (Auto-Yield enabled)" : ""}.`],
    [/^Откачено модов:\s*(\d+),\s*восстановлено файлов:\s*(\d+)\.$/i, "Rolled back mods: $1, restored files: $2."], [/^Откат (.+?):\s*удалено (\d+),\s*восстановлено (\d+)\.$/i, "Rollback $1: removed $2, restored $3."], [/^Мод (.+?) откачен из резервной копии\.$/i, "Mod $1 rolled back from backup."], [/^Игра «(.+)» (добавлена в библиотеку|удалена из библиотеки)\.$/i, (_m, g, a) => `Game "${g}" ${a.startsWith("добавлена") ? "added to library" : "removed from library"}.`],
    [/^Найдено игр:\s*(\d+)$/i, "Games found: $1"], [/^Показано модов:\s*(\d+)$/i, "Mods shown: $1"],
    [/^(L2|R2):\s*([^·]+?)\s*·\s*(S\d+)$/i, (_m, s, m, loc) => `${s}: ${translateTextToEn(m.trim())} · ${loc}`], [/^Сборка Windows\s+(\d+)\s+поддерживает попроцессный WASAPI loopback-захват\.$/i, "Windows Build $1 supports per-process WASAPI loopback capture."],
    [/^(L2|R2):\s*([^·]+?)\s*·\s*([^(]+?)\s*\((S\d+)\)$/i, (_m, s, mode, st, loc) => `${s}: ${translateTextToEn(mode)} · ${translateTextToEn(st)} (${loc})`],
    [/^Конфликтов Steam Input для нативных игр не найдено \(глобально:\s*(.+)\)\.$/i, (_m, g) => `No Steam Input conflicts for native games (global: ${g === "неизвестно" ? "unknown" : g === "вкл" ? "on" : g === "выкл" ? "off" : g}).`],
    [/^Локальный UDP\s+(\S+)\s+свободен для модов DSX(.*)$/i, "Local UDP $1 is available for DSX mods$2"], [/^Сторона\s+(LEFT|RIGHT)\s*·\s*Зона\s+(\d+)\s*=\s*(.+)$/i, "Side $1 · Zone $2 = $3"],
    [/^(DSB[12]:)\s*(\d+)\s*симв\.$/i, "$1 $2 chars"], [/^Экспортирован код\s+(DSB[12]:)\s*\((\d+)\s*симв\.\)\.\s*Готов к копированию\.$/i, "Exported $1 code ($2 chars). Ready to copy."], [/^·\s*Пунктир:\s*превью\s+(.+)$/i, "· Dashed: $1 preview"], [/^(?:Тест актуаторов|Actuator Bench):\s*отправлен безопасный шаг\s+(.+?)\.?$/i, (_m, s) => `Actuator Bench: sent safe step ${translateTextToEn(s)}.`], [/^(.+?)\s*\(Демо\):\s*(.+)$/i, (_m, ch, r) => `${translateTextToEn(ch)} (Demo): ${translateTextToEn(r)}`], [/^(.+?)\s*·\s*симулятор$/i, "$1 · simulator"], [/^Триггер\s+(L2|R2)\s+обновлён\s*\((.+)\)\.$/i, (_m, s, m) => `Trigger ${s} updated (${translateTextToEn(m)}).`], [/^10-зонная кривая\s*\((.+)\)\s*применена на\s*(L2|R2)\.$/i, (_m, m, s) => `10-zone curve (${translateTextToEn(m)}) applied to ${s}.`], [/^Профиль «(.+)» применён к слоту\s*(P\d)\.$/i, (_m, p, sl) => `Profile "${translateTextToEn(p)}" applied to slot ${sl}.`], [/^Режим DSP T2 сохранён\s*\((.+)\)\.$/i, (_m, m) => `DSP T2 mode saved (${translateTextToEn(m)}).`], [/^Микро-щелчки курков сохранены\s*\((ВКЛ|ВЫКЛ)\)\.$/i, (_m, st) => `Trigger micro-detents saved (${st === "ВКЛ" ? "ON" : "OFF"}).`],
  ];

  function translateTextToEn(raw) {
    if (typeof raw !== "string" || !raw) return raw;
    const lead = raw.match(/^\s*/)[0], trail = raw.match(/\s*$/)[0], core = raw.trim();
    if (!core) return raw;
    if (Object.prototype.hasOwnProperty.call(EN_EXACT, core)) return lead + EN_EXACT[core] + trail;
    const pdm = core.match(/^(.+?)\s*\(L2:\s*([^,]+),\s*R2:\s*([^)]+)\)$/);
    if (pdm && hasCyrillic(core)) return lead + `${translateTextToEn(pdm[1])} (L2: ${translateTextToEn(pdm[2].trim())}, R2: ${translateTextToEn(pdm[3].trim())})` + trail;
    const pm = core.match(/^(Профиль|Profile|Рекомендация|Recommendation):\s*(.+)$/i);
    if (pm) {
      const pfx = /^(профиль|profile)$/i.test(pm[1]) ? "Profile: " : "Recommendation: ";
      const rest = translateTextToEn(pm[2]);
      if (rest !== pm[2] || hasCyrillic(pm[1])) return lead + pfx + rest + trail;
    }
    if (/^Глобальные \(Win32\):/.test(core)) {
      return lead + core.replace(/^Глобальные \(Win32\):/, "Global (Win32):").replace(/\(пауза\)/g, "(pause)").replace(/\(пресет\)/g, "(preset)").replace(/\(хаптика\)/g, "(haptics)") + trail;
    }
    const idm = core.match(/^(.+?)\s*\(([a-z0-9_]+)\)$/);
    if (idm && hasCyrillic(idm[1])) {
      const tr = translateTextToEn(idm[1]);
      if (tr !== idm[1]) return lead + `${tr} (${idm[2]})` + trail;
    }
    const exm = core.match(/^EXE:\s*(.+?)\s*·\s*(.+)$/);
    if (exm && hasCyrillic(exm[2])) {
      const n = exm[2];
      const enNote = /телеметр|UDP\s*\d|OutGauge|Data Out|Shared Memory|Codemasters|SCS/i.test(n) ? "Live sim telemetry → adaptive triggers & RPM lightbar."
        : /DSU|эмулятор|гироскоп/i.test(n) ? "CemuHook / DSU gyro motion server (UDP :26760)."
        : /мод|DSX|OldKrab|tpetsas|ScriptHook/i.test(n) ? "DualSense mod support (DSX UDP / Direct-HID) with auto-profile fallback."
        : /нативн|Sony PC SDK|USB Yield|родн/i.test(n) ? "Native USB DualSense triggers & haptics (Auto-Yield on USB; auto-profile on BT)."
        : /Автопрофиль\s+([a-z0-9_]+)/i.test(n) ? `Auto-profile ${(n.match(/Автопрофиль\s+([a-z0-9_]+)/i) || [])[1] || "default"} + live Audio-to-Haptics.`
        : "Auto-profile & live Audio-to-Haptics.";
      return lead + `EXE: ${exm[1]} · ${enNote}` + trail;
    }
    for (let i = 0; i < EN_RX.length; i += 1) {
      if (EN_RX[i][0].test(core)) return lead + core.replace(EN_RX[i][0], EN_RX[i][1]) + trail;
    }
    return raw;
  }

  const origTextMap = new WeakMap(), origAttrMap = new WeakMap(), lastTrTextMap = new WeakMap(), lastTrAttrMap = new WeakMap();
  const I18N_ATTRS = ["placeholder", "title", "aria-label"];
  let domObserver = null, rafPending = false, origDocTitle = "";

  function isSkippedEl(el) {
    let cur = el;
    while (cur && cur.nodeType === 1) {
      if (SKIP_TAGS.has(cur.tagName) || (cur.id && SKIP_IDS.has(cur.id)) || (cur.getAttribute && cur.getAttribute("data-no-i18n") === "1")) return true;
      cur = cur.parentNode;
    }
    return false;
  }
  function translateTextNodeEn(node) {
    const cv = node.nodeValue || "";
    if (!hasCyrillic(cv)) {
      if (origTextMap.has(node) && lastTrTextMap.get(node) !== cv) { origTextMap.delete(node); lastTrTextMap.delete(node); }
      return;
    }
    if (!origTextMap.has(node) || lastTrTextMap.get(node) !== cv) origTextMap.set(node, cv);
    const nv = translateTextToEn(cv);
    lastTrTextMap.set(node, nv);
    if (nv !== cv) node.nodeValue = nv;
  }
  function hasCyrillicAttr(el) {
    if (!el || el.nodeType !== 1 || typeof el.getAttribute !== "function") return false;
    for (let i = 0; i < I18N_ATTRS.length; i += 1) { const v = el.getAttribute(I18N_ATTRS[i]); if (v && hasCyrillic(v)) return true; }
    return false;
  }
  function hasDescendantCyrillicAttr(el) {
    if (!el || !el.querySelectorAll) return false;
    const list = el.querySelectorAll("[placeholder],[title],[aria-label]");
    for (let i = 0; i < list.length; i += 1) { if (hasCyrillicAttr(list[i])) return true; }
    return false;
  }
  function applyElAttrs(el, lang) {
    if (!el || el.nodeType !== 1 || isSkippedEl(el) || typeof el.getAttribute !== "function") return;
    let saved = origAttrMap.get(el), last = lastTrAttrMap.get(el);
    if (lang === "en") {
      for (let i = 0; i < I18N_ATTRS.length; i += 1) {
        const a = I18N_ATTRS[i], val = el.getAttribute(a);
        if (!val) continue;
        if (!hasCyrillic(val)) {
          if (saved && Object.prototype.hasOwnProperty.call(saved, a) && (!last || last[a] !== val)) { delete saved[a]; if (last) delete last[a]; }
          continue;
        }
        if (!saved) { saved = {}; origAttrMap.set(el, saved); }
        if (!last) { last = {}; lastTrAttrMap.set(el, last); }
        if (!Object.prototype.hasOwnProperty.call(saved, a) || last[a] !== val) saved[a] = val;
        const tr = translateTextToEn(val); last[a] = tr;
        if (tr !== val) el.setAttribute(a, tr);
      }
    } else if (saved) {
      Object.entries(saved).forEach(([a, orig]) => { if (el.getAttribute(a) !== orig) el.setAttribute(a, orig); });
      origAttrMap.delete(el); lastTrAttrMap.delete(el);
    }
  }
  function applyNodeLang(root, lang) {
    if (!root || typeof document === "undefined") return;
    if (typeof document.createTreeWalker === "function") {
      const tw = document.createTreeWalker(root, 4);
      let node = tw.nextNode();
      while (node) {
        if (!isSkippedEl(node.parentNode)) {
          if (lang === "en") translateTextNodeEn(node);
          else if (origTextMap.has(node)) {
            const orig = origTextMap.get(node);
            if (node.nodeValue !== orig) node.nodeValue = orig;
            origTextMap.delete(node); lastTrTextMap.delete(node);
          }
        }
        node = tw.nextNode();
      }
    }
    if (root.nodeType === 1) applyElAttrs(root, lang);
    const els = root.querySelectorAll ? root.querySelectorAll("[placeholder],[title],[aria-label]") : [];
    for (let i = 0; i < els.length; i += 1) applyElAttrs(els[i], lang);
  }
  function applyDomLanguage(lang) {
    if (typeof document === "undefined" || !document.documentElement) return;
    document.documentElement.setAttribute("data-lang", lang); document.documentElement.setAttribute("lang", lang);
    if (!origDocTitle && document.title) origDocTitle = document.title;
    if (lang === "en") document.title = translateTextToEn(origDocTitle || document.title); else if (origDocTitle) document.title = origDocTitle;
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
          translateTextNodeEn(r.target);
        } else if (r.addedNodes && r.addedNodes.length) {
          for (let j = 0; j < r.addedNodes.length; j += 1) {
            const an = r.addedNodes[j];
            if (an.nodeType === 3 && !isSkippedEl(an.parentNode)) {
              if (hasCyrillic(an.nodeValue || "")) translateTextNodeEn(an);
            } else if (an.nodeType === 1 && !isSkippedEl(an)) {
              const hasTxt = hasCyrillic(an.textContent || ""), selfAttr = hasCyrillicAttr(an);
              if (hasTxt && !selfAttr && an.childNodes.length === 1 && an.firstChild.nodeType === 3) translateTextNodeEn(an.firstChild);
              else if (!hasTxt && selfAttr && (!an.childNodes || !an.childNodes.length)) applyElAttrs(an, "en");
              else if (hasTxt || selfAttr || hasDescendantCyrillicAttr(an)) pendingRoots.add(an);
            }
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
