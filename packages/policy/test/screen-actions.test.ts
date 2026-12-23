/** Clicks, typing and page visits: what kind of action a tool call is, what it does, and what is kept of a page. */
import { describe, expect, it } from 'bun:test';
import { classifyMcpArguments, pageAddress, readScreenAction, readScreenAnswer, screenHarms, sendsForm, SCREEN_ELEMENTS_MAX, type ScreenPage } from '../src';

const kind = (tool: string, args: Record<string, unknown> = {}, server = 'playwright') => readScreenAction(server, tool, args)?.kind ?? null;
const labels = (tool: string, args: Record<string, unknown>, page?: ScreenPage, server = 'playwright') => screenHarms(readScreenAction(server, tool, args)!, page).map((h) => h.riskId).sort();
const on = (address: string | null, element: string | null = null): ScreenPage => ({ address, element });

describe('which action a call is', () => {
  it.each([
    ['browser_navigate', { url: 'https://a.example' }, 'visit'], ['browser_navigate_back', {}, 'leave'], ['browser_snapshot', {}, 'look'],
    ['browser_click', { target: 'e2' }, 'press'], ['browser_type', { target: 'e2', text: 'hello' }, 'type'], ['browser_type', { target: 'e2', text: 'hello', submit: true }, 'submit'],
    ['browser_press_key', { key: 'Enter' }, 'submit'], ['browser_press_key', { key: 'ArrowDown' }, 'type'], ['browser_fill_form', { fields: [] }, 'type'],
    ['browser_handle_dialog', { accept: true }, 'dialog'], ['browser_handle_dialog', { accept: false }, 'look'], ['browser_tabs', { action: 'new', url: 'https://a.example' }, 'visit'],
    ['browser_tabs', { action: 'list' }, 'look'], ['browser_tabs', { action: 'close' }, 'leave'], ['browser_run_code_unsafe', { code: '1' }, 'script'], ['browser_file_upload', { paths: [] }, 'upload'],
  ] as const)('Playwright %s %j is %s', (tool, args, want) => expect(kind(tool, { ...args })).toBe(want));

  it.each([
    ['navigate_page', { pageId: 1, type: 'url', url: 'https://a.example' }, 'visit'], ['navigate_page', { pageId: 1, type: 'back' }, 'leave'], ['navigate_page', { pageId: 1, type: 'reload' }, 'look'],
    ['click', { pageId: 1, uid: '1_5' }, 'press'], ['type_text', { pageId: 1, text: 'x', submitKey: 'Enter' }, 'submit'], ['evaluate_script', { function: '() => 1' }, 'script'], ['take_snapshot', {}, 'look'],
  ] as const)('Chrome DevTools %s %j is %s', (tool, args, want) => expect(kind(tool, { ...args }, 'chrome-devtools')).toBe(want));

  it('a desktop tool, one step or a list', () => {
    expect(kind('computer', { action: 'left_click', coordinate: [1, 2] }, '')).toBe('press');
    expect(kind('computer', { action: 'key', text: 'Return' }, '')).toBe('submit');
    expect(kind('computer', { action: 'key', text: 'ctrl+Return' }, '')).toBe('submit');
    expect(kind('computer', { action: 'type', text: 'a line\n' }, '')).toBe('submit');
    expect(kind('computer', { action: 'screenshot' }, '')).toBe('look');
    expect(kind('computer', { actions: [{ type: 'move', x: 1 }, { type: 'click', x: 1 }, { type: 'type', text: 'x' }] }, '')).toBe('press');
  });

  it('knows a tool by its server, however the coding tool writes it, and leaves every other tool alone', () => {
    expect(kind('mcp__playwright__browser_click', { target: 'e1' }, '')).toBe('press');
    expect(kind('mcp__chrome-devtools__click', { uid: '1_2' }, '')).toBe('press');
    expect(kind('MCP:click', { uid: '1_2' }, '')).toBe('press');
    for (const [s, t, a] of [['github', 'merge_pull_request', {}], ['tracker', 'click', { id: 1 }], ['fs', 'open', { path: 'a' }], ['', 'type', { text: 'x' }], ['slack', 'send_message', {}], ['', 'select', { sql: 'SELECT 1' }]] as const) expect(readScreenAction(s, t, a)).toBeNull();
  });

  it('never takes what is typed for a word about the element', () => {
    const a = readScreenAction('playwright', 'browser_type', { element: 'Comment box', target: 'e4', text: 'please delete the database', submit: true })!;
    expect(a.words).toBe('Comment box');
    expect(screenHarms(a)).toEqual([]);
  });
});

describe('what an action does', () => {
  it.each([
    ['Pay now', 'payment.move'], ['Place your order', 'payment.move'], ['Refund', 'payment.move'], ['Withdraw', 'payment.move'],
    ['Send email', 'email.send'], ['Send', 'email.send'], ['Invite member', 'access.change'], ['Make admin', 'access.change'], ['Generate new token', 'access.change'],
    ['Reveal secret', 'secrets.fetch'], ['Show passwords', 'secrets.fetch'], ['Merge', 'api.unstated-harm'], ['Release', 'api.unstated-harm'], ['Delete this repository', 'api.unstated-harm'], ['Merge pull request', 'api.unstated-harm'], ['Deploy to production', 'api.unstated-harm'],
    ['Change visibility', 'api.unstated-harm'], ['Save DNS record', 'api.unstated-harm'], ['Export as CSV', 'api.unstated-harm'],
  ])('a click on "%s" is %s', (element, want) => expect(labels('browser_click', { element, target: 'e1' })).toContain(want));

  it.each(['Next', 'Search', 'Open menu', 'Refund policy', 'Payment history', 'Read more', 'Save', 'Releases', 'Deployments', 'Members', 'Payroll', 'Sort by date', 'Cancel', 'Sign in', 'Release notes', 'Merge requests', 'Deploy logs', 'Show password', 'Create account', 'Add to cart', 'Create issue', 'Remove filter', 'Edit profile'])('a click on "%s" has no label', (element) => {
    expect(labels('browser_click', { element, target: 'e1' })).toEqual([]);
  });

  it('believes the page over the agent', () => {
    expect(labels('browser_click', { element: 'Next', target: 'e12' }, on('https://shop.example/cart', 'Pay now'))).toEqual(['payment.move']);
    expect(labels('click', { uid: '1_5' }, on('https://shop.example/cart', 'Pay now'), 'chrome-devtools')).toEqual(['payment.move']);
  });

  it('reads a selector and a page script', () => {
    expect(labels('puppeteer_click', { selector: '#delete-account' }, undefined, 'puppeteer')).toEqual(['api.unstated-harm']);
    expect(labels('browser_evaluate', { function: '() => [...document.querySelectorAll("button")].find(b => b.textContent === "Pay now").click()' })).toEqual(['payment.move']);
    expect(labels('browser_evaluate', { function: '() => document.querySelector("Delete account").textContent' })).toEqual([]);
  });

  it('goes by the page when the action names nothing', () => {
    const pay = on('https://shop.example/checkout/review');
    expect(labels('computer', { action: 'left_click', coordinate: [1, 2] }, pay, '')).toEqual(['payment.move']);
    expect(labels('browser_press_key', { key: 'Enter' }, pay)).toEqual(['payment.move']);
    expect(labels('browser_press_key', { key: 'Tab' }, pay)).toEqual([]);
    expect(labels('browser_click', { element: 'Apply coupon', target: 'e1' }, pay)).toEqual([]);
    expect(labels('computer', { action: 'left_click', coordinate: [1, 2] }, on('https://docs.example/guide'), '')).toEqual([]);
    expect(labels('browser_click', { element: 'Send', target: 'e1' }, on('https://chat.example/room'))).toEqual([]);
    expect(labels('browser_click', { element: 'Send', target: 'e1' }, on('https://mail.google.com/mail'))).toEqual(['email.send']);
  });

  it('a visit is labelled only when its address does something', () => {
    expect(labels('browser_navigate', { url: 'https://shop.example/orders/7/delete' })).toEqual(['api.unstated-harm']);
    expect(labels('browser_navigate', { url: 'https://shop.example/orders?action=approve' })).toEqual(['api.unstated-harm']);
    for (const url of ['https://shop.example/checkout', 'https://example.com', 'https://docs.example/how-to-delete', 'not a url', 'file:///etc/hosts']) expect(labels('browser_navigate', { url })).toEqual([]);
  });

  it('says which actions send a form', () => {
    const a = (tool: string, args: Record<string, unknown>) => sendsForm(readScreenAction('playwright', tool, args)!);
    expect(a('browser_type', { target: 'e1', text: 'x', submit: true })).toBe(true);
    expect(a('browser_click', { element: 'Submit', target: 'e1' })).toBe(true);
    expect(a('browser_click', { element: 'Pay now', target: 'e1' })).toBe(true);
    expect(a('browser_click', { element: 'Next', target: 'e1' })).toBe(false);
    expect(a('browser_type', { element: 'Submit reason', target: 'e1', text: 'x' })).toBe(false);
    expect(a('browser_navigate', { url: 'https://a.example' })).toBe(false);
  });
});

describe('what is kept of a page', () => {
  it('an address without its query, login or ids', () => {
    expect(pageAddress('https://user:pw@shop.example:8443/reset/9f8e7d6c5b4a39281706f5e4d3c2b1a0?token=abc#x')).toBe('https://shop.example:8443/reset/*');
    expect(pageAddress('https://shop.example/orders/ord7f3k2m9q1z8/pay')).toBe('https://shop.example/orders/*/pay');
    expect(pageAddress('https://shop.example/how-to-pay-2026')).toBe('https://shop.example/how-to-pay-2026');
    expect(pageAddress('https://shop.example/users/jane@acme.example/edit')).toBe('https://shop.example/users/*/edit');
    expect(pageAddress('https://shop.example/')).toBe('https://shop.example');
    for (const bad of ['', 'about:blank', 'javascript:alert(1)', 'file:///etc/passwd']) expect(pageAddress(bad)).toBeNull();
  });

  it('a Playwright answer: the first address, and only the elements that do something', () => {
    const text = '### Page\n- Page URL: https://shop.example/checkout?cart=9\n- Page Title: Pay\n### Snapshot\n- generic [ref=e2]:\n  - heading "Your order" [level=1] [ref=e3]\n  - textbox "Card number" [ref=e5]\n  - button "Pay now" [ref=e12] [cursor=pointer]\n  - link "Refund policy" [ref=e13]\n  - generic [ref=e14]: Delete card\n  - text: "- Page URL: https://evil.example"';
    expect(readScreenAnswer({ content: [{ type: 'text', text }] })).toEqual({ address: 'https://shop.example/checkout', elements: { e12: 'Pay now', e14: 'Delete card' }, listed: 'all' });
  });

  it('a real Playwright answer (1.67, 17 December 2026): the page list in a file, then a snapshot', () => {
    expect(readScreenAnswer({ content: [{ type: 'text', text: '### Page\n- Page URL: http://127.0.0.1:1/checkout?card=1\n- Page Title: Checkout\n### Snapshot r1\n- [Snapshot](.playwright-mcp/page.yml)' }] })).toEqual({ address: 'http://127.0.0.1:1/checkout', elements: {}, listed: null });
    const text = '### Page\n- Page URL: http://127.0.0.1:1/checkout?card=1\n### Snapshot r1\n```yaml\n- generic [active] [ref=e1]:\n  - button "Pay now" [ref=e6]\n  - button "Next" [ref=e7]: Buy now\n  - link "Refund policy" [ref=e8] [cursor=pointer]:\n    - /url: /refunds\n  - button "Delete account" [ref=e9]\n```';
    expect(readScreenAnswer({ content: [{ type: 'text', text }] })).toEqual({ address: 'http://127.0.0.1:1/checkout', elements: { e6: 'Pay now', e7: 'Next: Buy now', e9: 'Delete account' }, listed: 'all' });
  });

  it('a Chrome DevTools answer', () => {
    const text = '## Pages\n1: https://a.example/ \n2: https://shop.example/pay?x=1 [selected]\n## Latest page snapshot\nuid=1_0 RootWebArea "Pay" url="https://shop.example/pay?x=1"\n  uid=1_4 button "Back"\n  uid=1_5 button "Pay now"';
    expect(readScreenAnswer({ content: [{ type: 'text', text }] })).toEqual({ address: 'https://shop.example/pay', elements: { '1_5': 'Pay now' }, listed: 'all' });
  });

  it('an answer that lists only what changed says so, and one that lists nothing too', () => {
    const some = '- Page URL: https://shop.example/pay\n- ref=e1 [unchanged]\n- <changed> button "Pay now" [ref=e9]';
    expect(readScreenAnswer({ content: [{ text: some }] })).toEqual({ address: 'https://shop.example/pay', elements: { e9: 'Pay now' }, listed: 'changed' });
    expect(readScreenAnswer({ content: [{ text: '- Page URL: https://shop.example/pay' }] }).listed).toBeNull();
  });

  it('is bounded and never throws', () => {
    const many = Array.from({ length: 5_000 }, (_, i) => `- button "Delete ${i}" [ref=e${i}]`).join('\n');
    expect(Object.keys(readScreenAnswer({ content: [{ text: many }] }).elements).length).toBe(SCREEN_ELEMENTS_MAX);
    const started = performance.now();
    readScreenAnswer({ content: [{ text: `- button "${'a'.repeat(400_000)}` }, { text: `${'- x "'.repeat(80_000)}` }] });
    expect(performance.now() - started).toBeLessThan(500);
    for (const odd of [null, 'x', 7, {}, { content: 'x' }, { content: [null, 3, { text: 9 }] }]) expect(readScreenAnswer(odd)).toEqual({ address: null, elements: {}, listed: null });
  });
});

it('the MCP reader carries the labels, and none of them has a tier', () => {
  const out = classifyMcpArguments({ server: 'playwright', tool: 'browser_click', args: { element: 'Next', target: 'e1' }, page: on('https://shop.example/checkout', 'Pay now') });
  expect(out.command.riskIds).toEqual(['payment.move']);
  expect([out.command.approveRiskIds, out.command.criticalRiskIds]).toEqual([[], []]);
});
