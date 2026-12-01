'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

const source = fs.readFileSync(path.join(__dirname, '../../../luci/shell/jobs.js'), 'utf8');
const stored = new Map();
const calls = [];
const statusRequests = [];
const phases = [];
const job = '22222222222222222222222222222222';
let accepting = false;
let sent = false;

function browser() {
    const timers = new Map();
    const progress = [];
    let next = 0;
    const api = vm.runInNewContext('(function () {\n' + source + '\n})()', {
        baseclass: {extend: value => value},
        operation: { begin(title) {
            const entry = {title, updates: [], ended: false};
            progress.push(entry);
            return {update: message => entry.updates.push(message), finish: message => { entry.finished = message; }};
        }},
        rpc: {declare: ({method}) => async (...args) => {
            if (method === 'job_submit') {
                calls.push(args);
                if (!accepting) return {error: calls.length === 1 ? 'Another KedrTM policy edit is running' : 'operation_busy'};
                sent = true;
                return {job, phase: 'queued'};
            }
            if (method === 'job_lookup') return {found: sent, job};
            assert.equal(method, 'job_status');
            statusRequests.push(args);
            return phases.length ? phases.shift() : {job, phase: 'applied', running: false};
        }},
        E: (tag, attrs, text) => ({tag, text}), _: text => text,
        window: {crypto: null}, ui: {},
        sessionStorage: {
            getItem: name => stored.get(name), setItem: (name, value) => stored.set(name, value),
            removeItem: name => stored.delete(name),
        },
        setTimeout(callback, delay) { timers.set(++next, {callback, delay}); return next; },
        clearTimeout(id) { timers.delete(id); },
    });
    return {
        api,
        progress,
        async tick(expectedDelay) {
            const [id, timer] = timers.entries().next().value;
            assert.equal(timer.delay, expectedDelay);
            timers.delete(id);
            await timer.callback();
        },
    };
}

(async function () {
    const first = browser();
    const pending = first.api.observer();
    const change = {operations: [{operation: 'assign', catalog: 'voice', method: 'direct'}]};
    await pending.start('assign', change, 'a'.repeat(64), true);
    assert.equal(pending.busy(), true);
    assert.equal(first.progress[0].finished, undefined);
    assert.match(first.progress[0].updates.at(-1), /автоматически/);
    await first.tick(250);
    assert.equal(calls.length, 2);

    accepting = true;
    phases.push({job, phase: 'applying', running: true});
    const reload = browser();
    const completed = [];
    const resumed = reload.api.observer({done: value => completed.push(value.phase)});
    await resumed.resume();
    assert.equal(calls.length, 3);
    assert.equal(new Set(calls.map(args => args[4])).size, 1);
    assert.equal(new Set(calls.map(args => args[1])).size, 1);
    assert.deepEqual(JSON.parse(calls[2][2]), change);
    await reload.tick(250);
    assert.deepEqual(completed, ['applied']);
    assert.match(reload.progress[0].finished, /Настройки применены/);
    assert.equal(resumed.busy(), false);
    assert.equal(stored.size, 0);
    console.log('A busy router accepts the original routing job after retries and page reload.');

    const watched = browser();
    const outcomes = [];
    const observer = watched.api.observer({done: value => outcomes.push(value.phase)});
    phases.push({job, phase: 'preparing', running: true, wait_for_phase: true},
        {job, phase: 'applying', running: true, wait_for_phase: true});
    await observer.start('assign', change, 'a'.repeat(64), true);
    await watched.tick(0);
    await watched.tick(0);
    assert.deepEqual(statusRequests.slice(-3), [[job], [job, 'preparing'], [job, 'applying']]);
    assert.deepEqual(outcomes, ['applied']);
    assert.equal(observer.busy(), false);
    console.log('LuCI waits for each new phase and unlocks on completion without a timer delay.');
})().catch(error => { console.error(error); process.exitCode = 1; });
