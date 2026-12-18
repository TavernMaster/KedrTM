'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const luci = path.join(__dirname, '../../../luci');
const jobsSource = fs.readFileSync(path.join(luci, 'shell/jobs.js'), 'utf8');
const pageSource = fs.readFileSync(path.join(luci, 'rules/own_distribution.js'), 'utf8');

function node(tag, attrs = {}, content = []) {
    return {
        tag, attrs, children: Array.isArray(content) ? content : [content], isConnected: true,
        addEventListener() {}, replaceChildren(...children) { this.children = children; },
        set textContent(value) { this.children = [value]; },
        get textContent() { return this.children.map(child => child?.textContent ?? child ?? '').join(''); }
    };
}

async function exercise(phase) {
    const events = [];
    const messages = [];
    const job = 'b'.repeat(32);
    const revision = 'a'.repeat(64);
    let accept, complete, reload, retry;
    let locked = false;
    const sandbox = vm.createContext({
        baseclass: {extend: value => value}, E: node, _: value => value,
        operation: {begin: () => ({
            update: message => messages.push(message),
            choose: message => { messages.push(message); return new Promise(resolve => { retry = resolve; }); },
            finish: message => messages.push(message),
            end() {}
        })},
        display: {group: () => []}, proxyCard: {symbol: () => node('span')},
        window: {crypto: null}, rpc: {declare: ({method}) => (...args) => {
            if (method === 'job_submit') {
                assert.equal(args[0], 'apply');
                assert.equal(args[1], revision);
                events.push('submit');
                return new Promise(resolve => { accept = resolve; });
            }
            assert.equal(method, 'job_status');
            return new Promise(resolve => { complete = resolve; });
        }},
        queueMicrotask, setTimeout, clearTimeout,
    });
    const load = source => vm.runInContext(`(function () {\n${source}\n})()`, sandbox);
    sandbox.jobs = load(jobsSource);
    const view = load(pageSource);
    const page = view.create({revision, categories: [],
        core: {phase: 'active', api_ready: true, capture_applied: true, desired_policy_matches: false}}, {
        redraw: () => events.push(`draw:${locked}`), lock: value => { locked = value; },
        reload: afterJob => {
            assert.equal(afterJob, true);
            events.push('reload');
            return new Promise(resolve => { reload = resolve; });
        },
    });
    const apply = page.actions.children[0].children[0];
    assert.equal(apply.disabled, false);
    apply.attrs.click();
    apply.attrs.click();
    assert.equal(apply.disabled, true);
    assert.equal(locked, true);
    assert.equal(page.catalogs.inert, true);
    assert.deepEqual(events, ['submit']);
    accept({job});
    await new Promise(setImmediate);
    complete({job, phase, revision: 'c'.repeat(64)});
    await new Promise(setImmediate);
    if (phase === 'applied') {
        assert.equal(locked, true);
        assert.equal(apply.disabled, true);
        assert.deepEqual(events, ['submit', 'reload']);
        assert.match(messages.at(-1), /Обновляем список правил/);
        assert.doesNotMatch(page.actions.textContent, /Обновляем|Настройки применены/);
        reload(false);
        await new Promise(setImmediate);
        assert.match(messages.at(-1), /Не удалось обновить список правил/);
        assert.equal(locked, true);
        retry(0);
        await new Promise(setImmediate);
        reload(true);
        await new Promise(setImmediate);
        assert.match(messages.at(-1), /Настройки применены/);
        assert.equal(locked, false);
        assert.equal(events.filter(event => event === 'submit').length, 1);
    } else {
        assert.equal(locked, false);
        assert.equal(apply.disabled, false);
        assert.deepEqual(events, ['submit']);
        assert.match(messages.at(-1), /Действие отклонено/);
    }
    assert.equal(page.catalogs.inert, false);
}

function exerciseQuic() {
    const route = {method: 'first', failover: ['first', 'second'], kill_switch: true,
        explicit: true, order: 0, exclude_devices: []};
    for (const [saved, expected, chosen] of [
        [{}, 'auto', 'off'], [{force_tcp: false}, 'auto', 'on'],
        [{force_tcp: true}, 'off', 'on'], [{quic_mode: 'on'}, 'on', 'auto']
    ]) {
        let dialog, submitted;
        const item = {id: 'sites', tcp: route, udp: {...route, ...saved}};
        const group = {id: item.id, name: 'Sites', label: 'Sites', sources: [item]};
        const sandbox = vm.createContext({
            baseclass: {extend: value => value}, E: node, _: value => value,
            display: {group: () => [group]}, proxyCard: {symbol: () => node('span')},
            rpc: {declare: () => () => {}},
            jobs: {observer: () => ({busy: () => false, start(action, args) {
                assert.equal(action, 'assign');
                submitted = args.operations;
            }})},
            ui: {showModal: (_, content) => { dialog = node('div', {}, content); }, hideModal() {}},
            dnsEditor: {make: () => ({read: () => null, node: node('div')})}
        });
        const view = vm.runInContext('(function () {\n' + pageSource + '\n})()', sandbox);
        const page = view.create({categories: [item]}, {redraw() {}, lock() {}});
        const find = (root, test) => root && (test(root) ? root :
            root.children?.map(child => find(child, test)).find(Boolean));
        find(page.forMethod('first'), el => el.attrs?.['data-catalog-settings']).attrs.click();
        assert.ok(find(dialog, el => el.attrs?.class === 'kedrtm-route-fields'));
        assert.ok(!find(dialog, el => el.attrs?.class === 'kedrtm-route-details'));
        assert.ok(!find(dialog, el => el.attrs?.class === 'kedrtm-device-exceptions'));
        const select = find(dialog, el => el.attrs?.name === 'quic_mode');
        assert.equal(select.value, expected);
        assert.equal(select.children.map(option => option.textContent).join('/'), 'Авто/Выкл/Вкл');
        select.value = chosen;
        find(dialog, el => el.tag === 'button' && el.textContent === 'Готово').attrs.click();
        find(page.actions, el => el.attrs?.['data-save-routes']).attrs.click();
        assert.equal(submitted.length, 1);
        assert.equal(submitted[0].network, undefined);
        assert.equal(submitted[0].quic_mode, chosen);
        assert.equal(submitted[0].force_tcp, undefined);
        assert.equal(submitted[0].kill_switch, true);
    }
}

(async () => {
    exerciseQuic();
    await exercise('applied');
    await exercise('rejected');
    console.log('Routing locks the cards during apply and retries the reload without resubmitting.');
})().catch(error => { console.error(error); process.exitCode = 1; });
