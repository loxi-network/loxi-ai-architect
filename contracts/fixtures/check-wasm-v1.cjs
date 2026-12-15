// Dependency-free execution of the Rust WASM fixture using Node's real engine.
// The existing independent Node oracle must still reproduce the golden file.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { execFileSync } = require('node:child_process');

const root = path.join(__dirname, '..');
const wasm = process.argv[2] || path.join(root,
    'target/wasm32-unknown-unknown/debug/examples/wasm_fixture.wasm');
assert.deepEqual(
    execFileSync(process.execPath, [path.join(__dirname, 'reference-v1.cjs')]),
    fs.readFileSync(path.join(__dirname, 'v1-golden.txt'))
);
console.log('Independent Node oracle: golden bytes unchanged');

(async () => {
    const { instance } = await WebAssembly.instantiate(fs.readFileSync(wasm), {});
    const e = instance.exports;
    const positives = [
        'AI profile frame', 'AI profile digest', 'AI task frame', 'AI task digest',
        'Core profile frame and AI identity binding', 'Core profile reference',
        'Core requirement frame', 'Core semantic digest',
        'Historical artifact commitment and distinct new identity', 'AI task/Core request binding',
        'Core manifest frame and identity binding', 'Parameters definition digest', 'Result definition digest',
    ];
    const mutations = ['header', 'version', 'algorithm', 'tag', 'trailing',
        'truncated', 'option', 'frame limit'];
    const negatives = ['AI', 'Core'].flatMap(domain =>
        mutations.map(mutation => domain + ' ' + mutation));
    assert.equal(e.positive_fixture_count(), positives.length);
    assert.equal(e.negative_fixture_count(), negatives.length);
    for (const [i, label] of positives.entries()) {
        assert.equal(e.positive_fixture(i), 1, label);
        console.log('PASS ' + label);
    }
    for (const [i, label] of negatives.entries()) {
        assert.equal(e.negative_fixture(i), 1, label);
        console.log('PASS ' + label);
    }
    console.log('WASM: ' + positives.length + '/' + positives.length + ' positive, '
        + negatives.length + '/' + negatives.length + ' negative vectors');
})().catch(error => { console.error(error); process.exitCode = 1; });
