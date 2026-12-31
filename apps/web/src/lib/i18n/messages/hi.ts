/**
 * Hindi (hi).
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

export const hi: Translation<Messages> = {
  common: {
    save: 'सहेजें',
    cancel: 'रद्द करें',
    retry: 'फिर से कोशिश करें',
    loading: 'लोड हो रहा है…',
    search: 'खोजें',
    close: 'बंद करें',
    unknown: 'अज्ञात',
    notMeasured: 'मापा नहीं गया',
  },

  nav: {
    dashboard: 'डैशबोर्ड',
    socInsights: 'SOC Insights',
    socOperations: 'SOC संचालन',
    alerts: 'अलर्ट',
    investigationQueue: 'जाँच कतार',
    cases: 'केस',
    campaigns: 'अभियान',
    aiAttackAgents: 'AI हमलावर एजेंट',
    hunt: 'थ्रेट हंटिंग',
    federatedSearch: 'फ़ेडरेटेड खोज',
    accessReview: 'एक्सेस समीक्षा',
    evaluateOnHistory: 'इतिहास पर परखें',
    explore: 'एक्सप्लोर',
    detectionRules: 'डिटेक्शन नियम',
    detectionCatalog: 'डिटेक्शन कैटलॉग',
    mitreCoverage: 'MITRE कवरेज',
    aiThreatCoverage: 'AI ख़तरा कवरेज',
    detectionTuning: 'डिटेक्शन ट्यूनिंग',
    shifts: 'शिफ़्ट',
    threatIntel: 'थ्रेट इंटेलिजेंस',
    attackGraph: 'अटैक ग्राफ़',
    aiCopilot: 'AI कोपायलट',
    coverageAdvisor: 'कवरेज सलाहकार',
    threatInformedGaps: 'ख़तरों पर आधारित कमियाँ',
    easm: 'EASM',
    playbooks: 'प्लेबुक',
    cloudContainment: 'क्लाउड कंटेनमेंट',
    marketplace: 'मार्केटप्लेस',
    fileIntegrity: 'फ़ाइल अखंडता (FIM)',
    honeytokens: 'हनीटोकन',
    aiEstate: 'AI इन्वेंटरी',
    agentToAgent: 'एजेंट-से-एजेंट',
    purpleTeam: 'पर्पल टीम',
    training: 'प्रशिक्षण',
    getStarted: 'शुरू करें',
    connectors: 'कनेक्टर',
    hostsTelemetry: 'होस्ट और टेलीमेट्री',
    users: 'उपयोगकर्ता',
    rolesPermissions: 'भूमिकाएँ और अनुमतियाँ',
    twoFactor: 'टू-फ़ैक्टर प्रमाणीकरण',
    expectedActivity: 'अपेक्षित गतिविधि',
    compliance: 'अनुपालन',
    msspDashboard: 'MSSP डैशबोर्ड',
    teamAnalytics: 'टीम एनालिटिक्स',
    slaTracking: 'SLA ट्रैकिंग',
    executiveDigest: 'कार्यकारी सारांश',
    costDashboard: 'लागत डैशबोर्ड',
    auditLog: 'ऑडिट लॉग',
    settings: 'सेटिंग्स',
  },

  navSection: {
    threatOperations: 'ख़तरा संचालन',
    intelligence: 'इंटेलिजेंस',
    automation: 'ऑटोमेशन',
    platform: 'प्लेटफ़ॉर्म',
  },

  alerts: {
    title: 'अलर्ट',
    empty: 'कोई अलर्ट नहीं',
    emptyHint: 'अभी तक आपके डिटेक्शन से कुछ मेल नहीं खाया है। इवेंट आना शुरू करने के लिए सेटिंग्स में कोई डेटा स्रोत जोड़ें।',
    loadFailed: 'अलर्ट लोड नहीं हो सके',
    loadFailedHint: 'कतार पढ़ी नहीं जा सकी, इसलिए यह खाली कतार नहीं है।',
    severity: 'गंभीरता',
    status: 'स्थिति',
    assignee: 'सौंपा गया',
    firstSeen: 'पहली बार देखा गया',
    lastSeen: 'आख़िरी बार देखा गया',
    count: '{count} अलर्ट',
    countOne: '1 अलर्ट',
  },

  severity: {
    critical: 'गंभीर',
    high: 'उच्च',
    medium: 'मध्यम',
    low: 'निम्न',
    info: 'सूचना',
  },

  cases: {
    title: 'केस',
    empty: 'कोई केस नहीं',
    loadFailed: 'केस लोड नहीं हो सके',
    openedAt: 'खोला गया',
  },

  hunt: {
    title: 'थ्रेट हंटिंग',
    ask: 'सामान्य भाषा में पूछें',
    run: 'हंट चलाएँ',
  },

  settings: {
    title: 'सेटिंग्स',
    language: 'भाषा',
    branding: 'ब्रांडिंग',
    retention: 'रिटेंशन',
    rulePacks: 'नियम पैक',
    delegations: 'प्रतिनिधिमंडल',
  },

  mssp: {
    title: 'प्रबंधित पोर्टफ़ोलियो',
    managedBy: 'इनके द्वारा प्रबंधित टेनेंट',
    subtitle: 'आपके प्रबंधित टेनेंट की सुरक्षा स्थिति',
    notMember: 'आप किसी टेनेंट का प्रबंधन नहीं करते',
    notMemberHint: 'यह दृश्य उन ऑपरेटरों के लिए है जो दूसरों की ओर से टेनेंट का प्रबंधन करते हैं। आपका खाता किसी ऑपरेटर संगठन से जुड़ा नहीं है, इसलिए दिखाने के लिए कोई पोर्टफ़ोलियो नहीं है। संगठन का स्वामी अपनी सेटिंग्स से आपको जोड़ सकता है।',
    loadFailed: 'पोर्टफ़ोलियो लोड नहीं हो सका',
    loadFailedHint: 'पोर्टफ़ोलियो API ने जवाब नहीं दिया। उसकी जगह कुछ नहीं दिखाया जा रहा।',
    loading: 'पोर्टफ़ोलियो लोड हो रहा है…',
    syntheticNote: '{count} डेमो अलर्ट अलग गिने गए हैं और ऊपर के आँकड़ों में शामिल नहीं हैं।',
    exportCsv: 'CSV निर्यात करें',
    noTenantsOrg: 'यह संगठन अभी किसी टेनेंट का प्रबंधन नहीं करता',
    noTenantsOrgHint: 'जब कोई टेनेंट इस संगठन का निमंत्रण स्वीकार करेगा, उसकी सुरक्षा स्थिति यहाँ दिखेगी।',
    noTenantsGranted: 'आपको किसी टेनेंट का एक्सेस नहीं दिया गया है',
    noTenantsGrantedHint: 'आपकी भूमिका केवल उन्हीं टेनेंट तक पहुँचती है जो आपको स्पष्ट रूप से दिए गए हैं, और कोई नहीं दिया गया। संगठन का स्वामी अपनी सेटिंग्स से उन्हें दे सकता है।',
    noMatch: 'इस फ़िल्टर से कोई टेनेंट मेल नहीं खाता',
    noMatchHint: 'पोर्टफ़ोलियो का हर टेनेंट चुने गए फ़िल्टर से बाहर है।',
    showAll: 'सभी टेनेंट दिखाएँ',
    tableLabel: 'टेनेंट पोर्टफ़ोलियो',
    openAlertsTitle: 'पूरे पोर्टफ़ोलियो में खुले अलर्ट',
    alertsLoadFailed: 'पोर्टफ़ोलियो अलर्ट लोड नहीं हो सके',
    alertsLoadFailedHint: 'अलर्ट फ़ीड ने जवाब नहीं दिया। उसकी जगह कुछ नहीं दिखाया जा रहा।',
    alertsLoading: 'अलर्ट लोड हो रहे हैं…',
    noOpenAlerts: 'कोई खुला अलर्ट नहीं',
    noOpenAlertsHint: 'इस पोर्टफ़ोलियो के किसी टेनेंट का अभी कोई खुला अलर्ट नहीं है।',
    inactive: '(निष्क्रिय)',
    seeded: '{count} डेमो',
    none: 'कोई नहीं',
    noEventsYet: 'अभी कोई इवेंट नहीं',
    cardActive: '{count} सक्रिय',
    cardSeverities: '{critical} गंभीर, {high} उच्च',
    cardUntriaged: 'पहले निर्णय की प्रतीक्षा',
    cardPastSla: '{count} SLA से बाहर',
    cardMttr: 'पिछले 30 दिनों में बंद केस',
    cardNoConnectors: 'कोई कनेक्ट नहीं',
    cardConnectorHealth: '{stale} पुराने, {error} त्रुटि',
  },

  msspColumn: {
    tenant: 'टेनेंट',
    openAlerts: 'खुले अलर्ट',
    critical: 'गंभीर',
    untriaged: 'बिना ट्राइएज',
    openCases: 'खुले केस',
    pastSla: 'SLA से बाहर',
    mttr: 'MTTR',
    connectors: 'कनेक्टर',
    lastEvent: 'आख़िरी इवेंट',
  },

  msspFilter: {
    all: 'सभी',
    critical: 'गंभीर अलर्ट',
    sla: 'SLA उल्लंघन',
    noConnectors: 'कोई कनेक्टर नहीं',
  },

  msspFilterHint: {
    all: 'पोर्टफ़ोलियो के सभी टेनेंट',
    critical: 'कम से कम एक खुला गंभीर अलर्ट',
    sla: 'कम से कम एक केस अपने SLA से बाहर',
    noConnectors: 'कोई डेटा स्रोत कनेक्ट नहीं',
  },

  msspAgents: {
    title: 'आपके ग्राहकों में AI हमलावर एजेंट',
    loadFailed: 'ग्राहकों के एजेंट लोड नहीं हो सके',
    loadFailedHint: 'पोर्टफ़ोलियो एजेंट दृश्य ने जवाब नहीं दिया। उसकी जगह कुछ नहीं दिखाया जा रहा।',
    empty: 'पिछले {days} दिनों में आपके {tenants} ग्राहकों में से एक से अधिक में कोई AI हमलावर एजेंट नहीं दिखा। एजेंट WAF, CDN, लोड बैलेंसर और API गेटवे लॉग से पहचाने जाते हैं, इसलिए जिन ग्राहकों के ये स्रोत जुड़े नहीं हैं उनकी तुलना नहीं हो सकती; किसी एजेंट को एक ग्राहक से दूसरे तक जाते देखने के लिए इन्हें जोड़ें।',
    modeAgentic: 'AI एजेंट',
    modeAutomated: 'स्वचालित स्रोत',
    reach: '{count} ग्राहकों में, {spread} में उन तक पहुँचा',
    stats: '{alerts} अलर्ट · {fingerprints} फ़िंगरप्रिंट · {addresses} पते',
    orderLabel: 'ग्राहक, उसी क्रम में जिसमें यह उन तक पहुँचा',
    notReached: 'अभी नहीं पहुँचा: {names}।',
    andMore: ' और {count} अन्य',
    warnFingerprint: 'उन्हें चेतावनी दें और इसके पहुँचने से पहले उनके एज पर इसका फ़िंगरप्रिंट ब्लॉक करें।',
    warnAddresses: 'उन्हें चेतावनी दें और इसके पहुँचने से पहले उनके एज पर इसके पते ब्लॉक करें।',
    reachedAll: 'यह आपके दायरे के हर ग्राहक तक पहुँच चुका है।',
    spreadMinutes: '{n} मिनट',
    spreadHours: '{n} घंटे',
    spreadDays: '{n} दिन',
  },

  msspHosts: {
    title: 'टेलीमेट्री भेजने वाले होस्ट, प्रति ग्राहक',
    loadFailed: 'इवेंट लेक से होस्ट की संख्या पढ़ी नहीं जा सकी।',
    customer: 'ग्राहक',
    hosts24h: 'होस्ट (24 घंटे)',
    collectors: 'कलेक्टर',
    expected: 'अपेक्षित',
    stale: 'पुराने',
    silent: 'मौन',
    noTelemetry: 'कोई टेलीमेट्री नहीं',
  },

  language: {
    description: 'कंसोल किस भाषा में दिखे, चुनें। यह इस डिवाइस पर सहेजी जाती है और आपकी प्रोफ़ाइल से सिंक होती है।',
    scopeTitle: 'क्या अनुवादित है',
    scopeNote: 'केवल नीचे सूचीबद्ध हिस्से शामिल हैं। आप कोई भी भाषा चुनें, बाक़ी कंसोल अंग्रेज़ी में ही रहेगा।',
    covered: 'अनुवादित',
    fallback: 'अंग्रेज़ी में दिखता है',
    absent: 'अनुवादित नहीं',
    coverage: '{total} में से {translated} पाठ',
    contribute: 'आपकी भाषा नहीं है? अंग्रेज़ी कैटलॉग के साथ एक कैटलॉग जोड़ें।',
    navigation: 'नेविगेशन',
  },
};
