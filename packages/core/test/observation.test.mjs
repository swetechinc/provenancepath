import test from 'node:test';
import assert from 'node:assert/strict';
import { observedLoss } from '../dist/index.js';
const before = {presence:'present', integrity:'valid', trust:'unknown', execution:'ok'};
test('observed credential loss', () => assert.equal(observedLoss(before,{...before,presence:'absent'}),true));
test('execution error is not loss', () => assert.equal(observedLoss(before,{...before,presence:'absent',execution:'error'}),false));
