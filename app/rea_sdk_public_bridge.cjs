'use strict';
// Public SDK methods only. Requires durable parent ACK before .respond().
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');
const readline = require('node:readline');
const canonical = v => JSON.stringify(v, (_, x) => x && typeof x === 'object' && !Array.isArray(x)
  ? Object.fromEntries(Object.keys(x).sort().map(k => [k, x[k]])) : x);
const hash = p => crypto.createHash('sha256').update(fs.readFileSync(p)).digest('hex');
function freeze(v) { if (v && typeof v === 'object') {Object.values(v).forEach(freeze);Object.freeze(v);}return v; }
async function describe(m) {
  const {lastUsedTime, ttlMs, ...info} = await m.getModelInfo();
  return {info, load: await m.getLoadConfig(), prediction: await m.getBasePredictionConfig()};
}
function validate(input) {
  if (input.mode !== 'predict' || input.boundary !== 'rea.sdk-public-boundary/1') throw Error('Explicit public prediction boundary required');
  if (!/^ws:\/\/127\.0\.0\.1:\d+$/.test(input.origin)) throw Error('Loopback origin required');
  if (input.public_policy?.mode !== 'experimental_decision_only') throw Error('Server configuration verification unavailable; production blocked');
  const o=input.options;
  if (!o || ![128,1024].includes(o.reasoningBudget) || !Number.isInteger(o.reasoningBudget) || o.enableThinking!==true || o.maxTokens!==4096 ||
      canonical(o.rawTools)!==canonical({type:'none'}) || canonical(o.toolChoice)!==canonical({type:'generic',mode:'none'}) ||
      o.contextOverflowPolicy!=='stopAtLimit' || canonical(o.structured)!==canonical({type:'json',jsonSchema:input.schema}) ||
      canonical(Object.keys(o).sort())!==canonical(['enableThinking','reasoningBudget','maxTokens','structured','rawTools','toolChoice','contextOverflowPolicy'].sort())) throw Error('Pinned decision-only SDK options required');
  if (!Number.isInteger(input.timeout_ms) || input.timeout_ms<1 || input.timeout_ms>240000 || !/^[a-f0-9]{64}$/.test(input.request_sha256)) throw Error('Bounded immutable request required');
}
async function run(input, {loadSDK, emit, commit, signal} = {}) {
  let invoked=false;
  try {
    validate(input);
    const pkgPath=path.join(path.dirname(input.sdk_entry),'..','package.json');
    const pkg=JSON.parse(fs.readFileSync(pkgPath));
    if (pkg.version!=='2.0.0' || path.basename(input.sdk_entry)!=='index.cjs') throw Error('SDK 2.0.0 CJS required');
    const sdk={version:pkg.version,entry_sha256:hash(input.sdk_entry),package_sha256:hash(pkgPath)};
    if (canonical(sdk)!==canonical(input.pin.sdk)) throw Error('SDK implementation changed');
    const {LMStudioClient}=loadSDK(input.sdk_entry);
    const client=new LMStudioClient({baseUrl:input.origin,logger:{debug(){},info(){},warn(){},error(){}}});
    const models=(await client.llm.listLoaded()).filter(m=>m.modelKey===input.model_key);
    if (models.length!==1) throw Error('One already loaded specific model required; loading forbidden');
    const model=models[0], snapshot=await describe(model);
    if (canonical(snapshot)!==canonical(input.pin.snapshot)) throw Error('Model/instance/config changed');
    emit({type:'ready',boundary:input.boundary,sdk,snapshot});
    const args=freeze(structuredClone({messages:input.messages,options:input.options}));
    const submission={request_sha256:input.request_sha256,model:snapshot.info.identifier,
      instance:snapshot.info.instanceReference,arguments:args};
    emit({type:'submission',boundary:input.boundary,submission});
    const ack=await commit();
    if (!ack || ack.type!=='commit' || ack.request!==input.request_sha256) throw Error('Durable submission ACK missing/mismatched');
    if (signal?.aborted) throw Error('Cancelled before SDK invocation');
    // This is a local public-method boundary, not proof of network delivery.
    invoked=true;
    emit({type:'invocation_started',boundary:input.boundary,request_sha256:input.request_sha256});
    const prediction=model.respond(args.messages,{...args.options,signal});
    for await (const f of prediction) emit({type:'fragment',fragment:{content:f.content,tokensCount:f.tokensCount,reasoningType:f.reasoningType}});
    const r=await prediction;
    emit({type:'terminal',boundary:input.boundary,request_sha256:input.request_sha256,
      content:r.content,reasoningContent:r.reasoningContent,nonReasoningContent:r.nonReasoningContent,
      stats:r.stats,modelInfo:r.modelInfo,roundIndex:r.roundIndex,snapshot_after:await describe(model),
      server_configuration:{status:'not_verified',reason:'No independent request-scoped public configuration attestation'},
      budget_enforcement:{status:'not_verified',reason:'No public cap-exhaustion event'}});
  } catch(e) { emit({type:'error',boundary:input.boundary,invocation_started:invoked,message:String(e.message)}); }
}
if (require.main===module) {
  const parentPid=process.ppid;setInterval(()=>{if(process.ppid!==parentPid)process.exit(2);},250).unref();
  const lines=readline.createInterface({input:process.stdin,crlfDelay:Infinity});const it=lines[Symbol.asyncIterator]();
  const emit=o=>process.stdout.write(JSON.stringify(o)+'\n');
  (async()=>{
    const first=await it.next();const input=JSON.parse(first.value);const abort=new AbortController();
    const timer=setTimeout(()=>abort.abort(),Math.min(input.timeout_ms||240000,240000));
    try {await run(input,{loadSDK:p=>require(p),emit,signal:abort.signal,commit:async()=>{const a=await it.next();return a.done?null:JSON.parse(a.value);}});}
    finally {clearTimeout(timer);lines.close();}
  })().catch(e=>emit({type:'error',boundary:'rea.sdk-public-boundary/1',invocation_started:false,message:String(e.message)}))
    .finally(()=>process.stdout.write('',()=>process.exit(0)));
}
module.exports={run,validate};
