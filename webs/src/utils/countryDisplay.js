const REGIONAL_INDICATOR_OFFSET = 0x1f1e6 - 65;
const COUNTRY_CODE_PATTERN = /^[A-Z]{2}$/;
const DEFAULT_DISPLAY_LOCALE = 'zh-CN';
const SEARCH_FALLBACK_LOCALES = ['zh-CN', 'en-US'];

export const COUNTRY_FALLBACK_EMOJI = String.fromCodePoint(0x1f310);

const UNKNOWN_COUNTRY_VALUES = new Set(['UNKNOWN', 'UNKNOWN COUNTRY', '未知', 'N/A', 'NA', '-', '--']);

const COUNTRY_SEARCH_ALIASES = {
  AE: ['UAE', '阿联酋'],
  CZ: ['Czech Republic'],
  GB: ['UK', 'Britain', 'Great Britain'],
  HK: ['Hong Kong', '中国香港'],
  ID: ['印尼'],
  MO: ['Macau', '中国澳门'],
  TR: ['Turkey'],
  TW: ['臺灣', '中国台湾'],
  US: ['USA', 'America']
};

const displayNamesCache = new Map();

const normalizeDisplayLocale = (language) => {
  const normalized = String(language || '')
    .replace('_', '-')
    .trim();
  const lower = normalized.toLowerCase();

  if (!lower || lower === 'zh' || lower === 'zh-cn' || lower === 'zh-hans' || lower.startsWith('zh-hans-')) {
    return 'zh-CN';
  }

  if (lower === 'en' || lower.startsWith('en-')) {
    return 'en-US';
  }

  return normalized || DEFAULT_DISPLAY_LOCALE;
};

const getRegionDisplayNames = (locale, style) => {
  if (typeof Intl === 'undefined' || typeof Intl.DisplayNames !== 'function') {
    return null;
  }

  const cacheKey = `${locale}:${style}`;
  if (displayNamesCache.has(cacheKey)) {
    return displayNamesCache.get(cacheKey);
  }

  let formatter = null;
  try {
    formatter = new Intl.DisplayNames([locale], { type: 'region', style, fallback: 'none' });
  } catch {
    formatter = null;
  }

  displayNamesCache.set(cacheKey, formatter);
  return formatter;
};

const lookupRegionName = (code, locale, style) => {
  const formatter = getRegionDisplayNames(locale, style);
  if (!formatter) return '';

  try {
    return formatter.of(code) || '';
  } catch {
    return '';
  }
};

const normalizeSearchText = (value) =>
  String(value || '')
    .trim()
    .toLowerCase()
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/\s+/g, ' ');

export const normalizeCountryCode = (value) => {
  if (typeof value !== 'string') return '';

  const code = value.trim().toUpperCase();
  if (!code || UNKNOWN_COUNTRY_VALUES.has(code)) return '';

  return code;
};

export const isoToFlag = (isoCode, fallback = '') => {
  const code = normalizeCountryCode(isoCode);
  if (!COUNTRY_CODE_PATTERN.test(code)) return fallback;

  const flagCode = code === 'TW' ? 'CN' : code;
  const codePoints = flagCode.split('').map((char) => REGIONAL_INDICATOR_OFFSET + char.charCodeAt(0));
  return String.fromCodePoint(...codePoints);
};

export const getCountryName = (linkCountry, language = DEFAULT_DISPLAY_LOCALE) => {
  const code = normalizeCountryCode(linkCountry);
  if (!COUNTRY_CODE_PATTERN.test(code) || code === 'ZZ') return '';

  const locale = normalizeDisplayLocale(language);
  const shortName = lookupRegionName(code, locale, 'short');
  if (shortName && !COUNTRY_CODE_PATTERN.test(shortName)) {
    return shortName;
  }

  return lookupRegionName(code, locale, 'long') || shortName || '';
};

export const formatCountry = (linkCountry) => {
  const code = normalizeCountryCode(linkCountry);
  if (!code) return '';

  const flag = isoToFlag(code);
  return flag ? `${flag} ${code}` : code;
};

export const formatCountryOption = (linkCountry, language = DEFAULT_DISPLAY_LOCALE) => {
  const baseLabel = formatCountry(linkCountry);
  if (!baseLabel) {
    return typeof linkCountry === 'string' ? linkCountry.trim() : '';
  }

  const countryName = getCountryName(linkCountry, language);
  return countryName ? `${baseLabel} ${countryName}` : baseLabel;
};

const getCountrySearchProfile = (linkCountry, language = DEFAULT_DISPLAY_LOCALE) => {
  const raw = typeof linkCountry === 'string' ? linkCountry.trim() : '';
  const code = normalizeCountryCode(linkCountry);
  const normalizedCode = normalizeSearchText(code || raw);
  const nameTerms = new Set();

  if (COUNTRY_CODE_PATTERN.test(code) && code !== 'ZZ') {
    const locales = new Set([normalizeDisplayLocale(language), ...SEARCH_FALLBACK_LOCALES]);
    locales.forEach((locale) => {
      const shortName = lookupRegionName(code, locale, 'short');
      const longName = lookupRegionName(code, locale, 'long');
      if (shortName) nameTerms.add(normalizeSearchText(shortName));
      if (longName) nameTerms.add(normalizeSearchText(longName));
    });

    const aliases = COUNTRY_SEARCH_ALIASES[code];
    if (aliases) {
      aliases.forEach((alias) => {
        const normalizedAlias = normalizeSearchText(alias);
        if (normalizedAlias) nameTerms.add(normalizedAlias);
      });
    }
  }

  const allTerms = [];
  if (normalizedCode) allTerms.push(normalizedCode);
  nameTerms.forEach((term) => {
    if (term && term !== normalizedCode) {
      allTerms.push(term);
    }
  });

  const formattedLabel = normalizeSearchText(formatCountryOption(linkCountry, language));
  if (formattedLabel && !allTerms.includes(formattedLabel)) {
    allTerms.push(formattedLabel);
  }

  return {
    codeTerm: normalizedCode,
    nameTerms: Array.from(nameTerms),
    allTerms
  };
};

const getCountryMatchRank = (linkCountry, normalizedQuery, tokens, language) => {
  const { codeTerm, nameTerms, allTerms } = getCountrySearchProfile(linkCountry, language);
  if (allTerms.length === 0) return -1;

  const isMatched = tokens.every((token) => allTerms.some((term) => term.includes(token)));
  if (!isMatched) return -1;

  if (codeTerm === normalizedQuery) return 0;
  if (nameTerms.includes(normalizedQuery)) return 1;
  if (codeTerm.startsWith(normalizedQuery) || nameTerms.some((term) => term.startsWith(normalizedQuery))) {
    return 2;
  }

  return 3;
};

export const matchesCountryQuery = (linkCountry, query, language = DEFAULT_DISPLAY_LOCALE) => {
  const normalizedQuery = normalizeSearchText(query);
  if (!normalizedQuery) return true;

  const tokens = normalizedQuery.split(' ').filter(Boolean);
  return getCountryMatchRank(linkCountry, normalizedQuery, tokens, language) !== -1;
};

export const filterCountryOptions = (options, state, language = DEFAULT_DISPLAY_LOCALE) => {
  if (!Array.isArray(options)) return [];

  const normalizedQuery = normalizeSearchText(state?.inputValue);
  if (!normalizedQuery) return options;

  const tokens = normalizedQuery.split(' ').filter(Boolean);
  return options
    .map((option, index) => ({
      option,
      index,
      rank: getCountryMatchRank(option, normalizedQuery, tokens, language)
    }))
    .filter((item) => item.rank !== -1)
    .sort((a, b) => a.rank - b.rank || a.index - b.index)
    .map((item) => item.option);
};

export const getCountryDisplay = (linkCountry, { unknownLabel = 'Unknown', fallbackFlag = COUNTRY_FALLBACK_EMOJI } = {}) => {
  const code = normalizeCountryCode(linkCountry);

  if (!code) {
    return {
      flag: fallbackFlag,
      code: '',
      label: unknownLabel,
      text: `${fallbackFlag} ${unknownLabel}`,
      isUnknown: true
    };
  }

  const flag = isoToFlag(code, fallbackFlag);

  return {
    flag,
    code,
    label: code,
    text: `${flag} ${code}`,
    isUnknown: false
  };
};
