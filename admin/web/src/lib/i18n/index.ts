import { en, type Dict } from './en';
import { zh } from './zh';
import type { Locale } from '../types';

export type { Dict };

export function getDict(locale: Locale): Dict {
  return locale === 'zh' ? zh : en;
}
