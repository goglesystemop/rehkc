'use strict';
// Acceptance-only SDK process. No .model(), .act(), plugins or model management.
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const canonical = v => JSON.stringify(v, (_, x) => x && typeof x === 'object' && !Array.isArray(x)
  ? Object.fromEntries(Object.keys(x).sort().map(k => [k, x[k]])) : x);
const emit = o => process.stdout.write(JSON.stringify(o) + '\n');
const hash = p => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');

function options(schema, reasoningBudget = 1024) {
  if (!Number.isInteger(reasoningBudget) || ![128, 1024].includes(reasoningBudget)) throw Error('Explicit acceptance budget required');
  return {enableThinking: true, reasoningBudget, maxTokens: 4096,
    structured: {type: 'json', jsonSchema: schema}, rawTools: {type: 'none'},
    toolChoice: {type: 'generic', mode: 'none'}, contextOverflowPolicy: 'stopAtLimit'};
}
async function describe(m) {
  const info = await m.getModelInfo();
  const {lastUsedTime, ttlMs, ...identity} = info;
  return {info: identity, load: await m.getLoadConfig(), prediction: await m.getBasePredictionConfig()};
}
async function main(input) {
  if (!['inspect', 'predict'].includes(input.mode)) throw Error('Explicit inspect/predict required');
  if (!/^ws:\/\/127\.0\.0\.1:\d+$/.test(input.origin)) throw Error('Loopback SDK origin required');
  const pkgPath = path.join(path.dirname(input.sdk_entry), '..', 'package.json');
  const pkg = JSON.parse(fs.readFileSync(pkgPath));
  if (pkg.version !== '2.0.0' || path.basename(input.sdk_entry) !== 'index.cjs') throw Error('Pinned SDK 2.0.0 CJS required');
  const {LMStudioClient} = require(input.sdk_entry);
  const client = new LMStudioClient({baseUrl: input.origin, logger: {debug(){},info(){},warn(){},error(){}}});
  const models = (await client.llm.listLoaded()).filter(m => m.modelKey === input.model_key);
  if (models.length !== 1) throw Error('Exactly one already loaded model required; no loading');
  const model = models[0], snapshot = await describe(model);
  const sdk = {version: pkg.version, entry_sha256: hash(input.sdk_entry), package_sha256: hash(pkgPath)};
  if (input.mode === 'inspect') { emit({type: 'inventory', sdk, snapshot}); return; }
  if (canonical(snapshot) !== canonical(input.pin.snapshot) || canonical(sdk) !== canonical(input.pin.sdk)) throw Error('SDK/model/instance/config changed');
  if (canonical(input.options) !== canonical(options(input.schema, input.options.reasoningBudget))) throw Error('Fixed prediction options changed');
  emit({type: 'ready', sdk, snapshot});
  let dispatches = 0;
  // Version-pinned observation of the actual SDK channel; forwards unchanged.
  const create = model.port.createChannel.bind(model.port);
  model.port.createChannel = (name, body, ...rest) => {
    if (name !== 'predict' || ++dispatches !== 1) throw Error('Only one predict channel permitted');
    emit({type: 'issued', channel: name, body});
    return create(name, body, ...rest);
  };
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(), input.timeout_ms);
  let prediction;
  try {
    prediction = model.respond(input.messages, {...input.options, signal: abort.signal,
      onToolCallRequestStart(){throw Error('Unexpected tool call');}});
    for await (const f of prediction) emit({type: 'fragment', fragment: f});
    const r = await prediction;
    emit({type: 'terminal', content: r.content, reasoningContent: r.reasoningContent,
      nonReasoningContent: r.nonReasoningContent, stats: r.stats, modelInfo: r.modelInfo,
      loadConfig: r.loadConfig, predictionConfig: r.predictionConfig, roundIndex: r.roundIndex,
      dispatches});
  } catch (e) { emit({type: 'error', sent: dispatches > 0, message: String(e.message)}); }
  finally { clearTimeout(timer); }
}
if (require.main === module) {
  const parentPid = process.ppid;
  // A killed test worker must not leave its Node bridge orphaned. This exits
  // only our bridge; remote completion remains unknown and is never retried.
  setInterval(() => { if (process.ppid !== parentPid) process.exit(2); }, 250).unref();
  let raw = '';
  process.stdin.setEncoding('utf8');
  process.stdin.on('data', x => { raw += x; if (raw.length > 1024 * 1024) process.exit(3); });
  process.stdin.on('end', async () => {
    const timer = setTimeout(() => {emit({type:'error',sent:false,message:'Discovery deadline'});process.exit(2);}, 20000);
    try {
      const input = JSON.parse(raw);
      // Discovery timer is replaced by the outer Python deadline for predict.
      if (input.mode === 'predict') clearTimeout(timer);
      await main(input);
    } catch (e) { emit({type:'error',sent:false,message:String(e.message)}); }
    clearTimeout(timer);
    process.stdout.write('', () => process.exit(0));
  });
}
module.exports = {options, canonical};
