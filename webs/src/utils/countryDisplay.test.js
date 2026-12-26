import assert from 'node:assert/strict';
import { test } from 'node:test';
import { filterCountryOptions, formatCountry, formatCountryOption, getCountryName, matchesCountryQuery } from './countryDisplay.js';

test('resolves localized country names for zh-CN and en-US', () => {
  assert.equal(getCountryName('JP', 'zh-CN'), '日本');
  assert.equal(getCountryName('HK', 'zh-CN'), '香港');
  assert.equal(getCountryName('SC', 'zh-CN'), '塞舌尔');
  assert.equal(getCountryName('TR', 'zh-CN'), '土耳其');
  assert.equal(getCountryName('US', 'en-US'), 'United States');
  assert.equal(getCountryName('GB', 'en-US'), 'United Kingdom');
  assert.equal(getCountryName('HK', 'en-US'), 'Hong Kong');
  assert.equal(getCountryName('ZZ', 'zh-CN'), '');
  assert.equal(getCountryName('CUSTOM', 'zh-CN'), '');
});

test('formats country options with flag, code, and localized name', () => {
  assert.equal(formatCountry('JP'), '🇯🇵 JP');
  assert.equal(formatCountryOption('JP', 'zh-CN'), '🇯🇵 JP 日本');
  assert.equal(formatCountryOption('US', 'en-US'), '🇺🇸 US United States');
  assert.equal(formatCountryOption('CUSTOM', 'zh-CN'), 'CUSTOM');
});

test('matches countries by code, Chinese name, English name, aliases, and diacritic-folded text', () => {
  assert.equal(matchesCountryQuery('JP', 'jp', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('JP', '日本', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('JP', 'Japan', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('JP', 'jp 日本', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('TR', '土耳其', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('TR', 'turkey', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('TR', 'turkiye', 'en-US'), true);
  assert.equal(matchesCountryQuery('AE', '阿联酋', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('AE', 'uae', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('ID', '印尼', 'zh-CN'), true);
  assert.equal(matchesCountryQuery('GB', 'uk', 'en-US'), true);
  assert.equal(matchesCountryQuery('JP', '韩国', 'zh-CN'), false);
});

test('filters and ranks exact code matches ahead of substring matches', () => {
  const options = ['AU', 'AT', 'RU', 'US', 'JP', 'TR', 'SC'];

  assert.deepEqual(filterCountryOptions(options, { inputValue: '' }, 'zh-CN'), options);
  assert.deepEqual(filterCountryOptions(options, { inputValue: 'us' }, 'zh-CN')[0], 'US');
  assert.deepEqual(filterCountryOptions(options, { inputValue: '土耳其' }, 'zh-CN'), ['TR']);
  assert.deepEqual(filterCountryOptions(options, { inputValue: '塞舌尔' }, 'zh-CN'), ['SC']);
  assert.deepEqual(filterCountryOptions(options, { inputValue: 'japan' }, 'zh-CN'), ['JP']);
});
