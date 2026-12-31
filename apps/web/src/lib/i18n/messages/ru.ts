/**
 * Russian (ru).
 *
 * Complete against the base catalogue, like the French one: every key the
 * console reads has a string here, so a reader sees no English on the
 * translated surfaces. The rest of the console stays in English, which the
 * language panel says in this language.
 *
 * Product and standard names (MITRE, EASM, SLA, MTTR, CSV, SOC Insights)
 * stay as written. Event payloads and identifiers are in no catalogue.
 *
 * To correct a string, change it here; `scripts/check_i18n_keys.py` checks
 * this file against `en.ts` both ways.
 */

import type { Messages } from './en';

type Translation<T> = { [K in keyof T]?: T[K] extends string ? string : Translation<T[K]> };

export const ru: Translation<Messages> = {
  common: {
    save: 'Сохранить',
    cancel: 'Отмена',
    retry: 'Повторить',
    loading: 'Загрузка…',
    search: 'Поиск',
    close: 'Закрыть',
    unknown: 'Неизвестно',
    notMeasured: 'Не измерено',
  },

  nav: {
    dashboard: 'Панель',
    socInsights: 'SOC Insights',
    socOperations: 'Операции SOC',
    alerts: 'Оповещения',
    investigationQueue: 'Очередь расследований',
    cases: 'Инциденты',
    campaigns: 'Кампании',
    aiAttackAgents: 'Атакующие ИИ-агенты',
    hunt: 'Охота за угрозами',
    federatedSearch: 'Федеративный поиск',
    accessReview: 'Проверка доступа',
    evaluateOnHistory: 'Оценка на истории',
    explore: 'Обзор',
    detectionRules: 'Правила обнаружения',
    detectionCatalog: 'Каталог обнаружений',
    mitreCoverage: 'Покрытие MITRE',
    aiThreatCoverage: 'Покрытие ИИ-угроз',
    detectionTuning: 'Настройка обнаружений',
    shifts: 'Смены',
    threatIntel: 'Разведка угроз',
    attackGraph: 'Граф атаки',
    aiCopilot: 'ИИ-помощник',
    coverageAdvisor: 'Советник по покрытию',
    threatInformedGaps: 'Пробелы с учётом угроз',
    easm: 'EASM',
    playbooks: 'Плейбуки',
    cloudContainment: 'Сдерживание в облаке',
    marketplace: 'Маркетплейс',
    fileIntegrity: 'Целостность файлов (FIM)',
    honeytokens: 'Ханитокены',
    aiEstate: 'Реестр ИИ',
    agentToAgent: 'Агент-агент',
    purpleTeam: 'Purple Team',
    training: 'Обучение',
    getStarted: 'Начало работы',
    connectors: 'Коннекторы',
    hostsTelemetry: 'Хосты и телеметрия',
    users: 'Пользователи',
    rolesPermissions: 'Роли и права',
    twoFactor: 'Двухфакторная аутентификация',
    expectedActivity: 'Ожидаемая активность',
    compliance: 'Соответствие требованиям',
    msspDashboard: 'Панель MSSP',
    teamAnalytics: 'Аналитика команды',
    slaTracking: 'Контроль SLA',
    executiveDigest: 'Сводка для руководства',
    costDashboard: 'Панель затрат',
    auditLog: 'Журнал аудита',
    settings: 'Настройки',
  },

  navSection: {
    threatOperations: 'Противодействие угрозам',
    intelligence: 'Разведка',
    automation: 'Автоматизация',
    platform: 'Платформа',
  },

  alerts: {
    title: 'Оповещения',
    empty: 'Нет оповещений',
    emptyHint: 'Пока ничего не совпало с вашими правилами обнаружения. Подключите источник данных в разделе «Настройки», чтобы начать получать события.',
    loadFailed: 'Не удалось загрузить оповещения',
    loadFailedHint: 'Очередь не удалось прочитать, поэтому это не пустая очередь.',
    severity: 'Критичность',
    status: 'Статус',
    assignee: 'Исполнитель',
    firstSeen: 'Впервые замечено',
    lastSeen: 'Последний раз замечено',
    count: 'Оповещений: {count}',
    countOne: '1 оповещение',
  },

  severity: {
    critical: 'Критическая',
    high: 'Высокая',
    medium: 'Средняя',
    low: 'Низкая',
    info: 'Информационная',
  },

  cases: {
    title: 'Инциденты',
    empty: 'Нет инцидентов',
    loadFailed: 'Не удалось загрузить инциденты',
    openedAt: 'Открыт',
  },

  hunt: {
    title: 'Охота за угрозами',
    ask: 'Спросите обычным языком',
    run: 'Запустить поиск',
  },

  settings: {
    title: 'Настройки',
    language: 'Язык',
    branding: 'Брендинг',
    retention: 'Хранение',
    rulePacks: 'Наборы правил',
    delegations: 'Делегирование',
  },

  mssp: {
    title: 'Управляемый портфель',
    managedBy: 'Арендаторы под управлением',
    subtitle: 'Состояние защищённости арендаторов, которыми вы управляете',
    notMember: 'Вы не управляете ни одним арендатором',
    notMemberHint: 'Этот раздел для операторов, которые управляют арендаторами от имени других. Ваша учётная запись не принадлежит ни одной организации-оператору, поэтому показывать нечего. Владелец организации может добавить вас в своих настройках.',
    loadFailed: 'Не удалось загрузить портфель',
    loadFailedHint: 'API портфеля не ответил. Вместо него ничего не показывается.',
    loading: 'Загрузка портфеля…',
    syntheticNote: 'Демонстрационные оповещения ({count}) считаются отдельно и не входят в показатели выше.',
    exportCsv: 'Экспорт в CSV',
    noTenantsOrg: 'Эта организация пока не управляет ни одним арендатором',
    noTenantsOrgHint: 'Когда арендатор примет приглашение этой организации, его состояние появится здесь.',
    noTenantsGranted: 'Вам не предоставлен доступ ни к одному арендатору',
    noTenantsGrantedHint: 'Ваша роль охватывает только арендаторов, явно предоставленных вам, а таких нет. Владелец организации может предоставить их в своих настройках.',
    noMatch: 'Нет арендаторов, подходящих под этот фильтр',
    noMatchHint: 'Все арендаторы портфеля не попадают под выбранный фильтр.',
    showAll: 'Показать всех арендаторов',
    tableLabel: 'Портфель арендаторов',
    openAlertsTitle: 'Открытые оповещения по всему портфелю',
    alertsLoadFailed: 'Не удалось загрузить оповещения портфеля',
    alertsLoadFailedHint: 'Лента оповещений не ответила. Вместо неё ничего не показывается.',
    alertsLoading: 'Загрузка оповещений…',
    noOpenAlerts: 'Нет открытых оповещений',
    noOpenAlertsHint: 'Сейчас ни у одного арендатора в портфеле нет открытых оповещений.',
    inactive: '(неактивен)',
    seeded: 'демо: {count}',
    none: 'Нет',
    noEventsYet: 'Событий пока нет',
    cardActive: 'активных: {count}',
    cardSeverities: 'критических: {critical}, высоких: {high}',
    cardUntriaged: 'Ожидает первого вердикта',
    cardPastSla: 'с нарушением SLA: {count}',
    cardMttr: 'Инциденты, закрытые за последние 30 дней',
    cardNoConnectors: 'Ничего не подключено',
    cardConnectorHealth: 'устаревших: {stale}, с ошибкой: {error}',
  },

  msspColumn: {
    tenant: 'Арендатор',
    openAlerts: 'Открытые оповещения',
    critical: 'Критические',
    untriaged: 'Без разбора',
    openCases: 'Открытые инциденты',
    pastSla: 'С нарушением SLA',
    mttr: 'MTTR',
    connectors: 'Коннекторы',
    lastEvent: 'Последнее событие',
  },

  msspFilter: {
    all: 'Все',
    critical: 'Критические оповещения',
    sla: 'SLA нарушен',
    noConnectors: 'Нет коннекторов',
  },

  msspFilterHint: {
    all: 'Все арендаторы портфеля',
    critical: 'Хотя бы одно открытое критическое оповещение',
    sla: 'Хотя бы один инцидент с нарушением SLA',
    noConnectors: 'Нет подключённых источников данных',
  },

  msspAgents: {
    title: 'Атакующие ИИ-агенты у ваших клиентов',
    loadFailed: 'Не удалось загрузить агентов по клиентам',
    loadFailedHint: 'Представление агентов по портфелю не ответило. Вместо него ничего не показывается.',
    empty: 'За последние {days} дн. ни один атакующий ИИ-агент не замечен более чем у одного из ваших клиентов ({tenants}). Агенты распознаются по журналам WAF, CDN, балансировщиков нагрузки и API-шлюзов, поэтому клиентов без этих источников сравнить нельзя; подключите их, чтобы увидеть, как агент переходит от клиента к клиенту.',
    modeAgentic: 'ИИ-агент',
    modeAutomated: 'Автоматизированный источник',
    reach: 'у клиентов: {count}, охвачены за {spread}',
    stats: 'оповещений: {alerts} · отпечатков: {fingerprints} · адресов: {addresses}',
    orderLabel: 'Клиенты в порядке, в котором он их достиг',
    notReached: 'Ещё не достигнуты: {names}.',
    andMore: ' и ещё {count}',
    warnFingerprint: 'Предупредите их и заблокируйте его отпечаток на их периметре, пока он туда не дошёл.',
    warnAddresses: 'Предупредите их и заблокируйте его адреса на их периметре, пока он туда не дошёл.',
    reachedAll: 'Он достиг всех клиентов в вашей зоне.',
    spreadMinutes: '{n} мин',
    spreadHours: '{n} ч',
    spreadDays: '{n} дн.',
  },

  msspHosts: {
    title: 'Хосты, отправляющие телеметрию, по клиентам',
    loadFailed: 'Не удалось прочитать число хостов из хранилища событий.',
    customer: 'Клиент',
    hosts24h: 'Хосты (24 ч)',
    collectors: 'Сборщики',
    expected: 'Ожидается',
    stale: 'Устаревшие',
    silent: 'Молчащие',
    noTelemetry: 'нет телеметрии',
  },

  language: {
    description: 'Выберите язык консоли. Сохраняется на этом устройстве и синхронизируется с вашим профилем.',
    scopeTitle: 'Что переводится',
    scopeNote: 'Переведены только перечисленные ниже разделы. Остальная консоль остаётся на английском, какой бы язык вы ни выбрали.',
    covered: 'Переведено',
    fallback: 'Показывается на английском',
    absent: 'Не переведено',
    coverage: '{translated} из {total} строк',
    contribute: 'Вашего языка нет? Добавьте каталог рядом с английским.',
    navigation: 'Навигация',
  },
};
