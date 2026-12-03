import { config } from '@vue/test-utils';
import { vi } from 'vitest';

/** `$t`/`trans` stand-in: the English key with `:params` filled, so tests assert on the source strings. */
export const translate = (key: string, params: Record<string, string> = {}): string =>
    Object.entries(params).reduce((text, [name, value]) => text.replace(`:${name}`, value), key);

vi.mock('laravel-vue-i18n', () => ({ trans: translate }));
config.global.mocks = { $t: translate };

// jsdom has no modal dialogs.
if (!HTMLDialogElement.prototype.showModal) {
    HTMLDialogElement.prototype.showModal = function (this: HTMLDialogElement) {
        this.open = true;
    };
    HTMLDialogElement.prototype.close = function (this: HTMLDialogElement) {
        this.open = false;
    };
}
