import { init, createLatch } from '@machineyearningengineer/latch-kernel';

const $ = id => document.getElementById(id);
const panel = document.querySelector('.result');
const policy = `{
  "layers": [{
    "budget": "0.05",
    "rules": [
      {"route":"github", "tool":"read_issue", "verdict":"allow",
       "requireReadOnly":true, "rejectDestructive":true},
      {"route":"github", "tool":"delete_repository", "verdict":"gate"},
      {"route":"github", "tool":"change_billing", "verdict":"deny"}
    ],
    "blockedTools": ["github__export_keys"]
  }]
}`;

const explanations = {
  ruleMatch: {
    allow: 'The matching rules allow this call without a prompt.',
    gate: 'An operator must approve this request before it can run.',
    deny: 'A matching rule explicitly denies this call.',
    hide: 'A matching rule hides this tool from discovery and blocks the call.',
  },
  blockedTool: 'The policy blocks this tool and omits it from discovery.',
  defaultDeny: 'At least one layer has no matching rule for this request.',
  unsatisfiedNeed: 'A required condition is missing from the request.',
  overBudget: 'The estimate exceeds the lowest budget in the policy.',
  missingEstimate: 'A budget applies. Enter an estimated cost to check this call.',
};

function dollars(micros) {
  const digits = micros.padStart(7, '0');
  const fraction = digits.slice(-6).replace(/0+$/, '').padEnd(2, '0');
  return '$' + digits.slice(0,-6) + '.' + fraction;
}

function render(result, error) {
  const {verdict, reason, estimatedMicros: cost, budgetMicros: cap} = result || {};
  panel.dataset.state = verdict || 'invalid';
  $('verdict').textContent = verdict || 'Invalid';
  $('why').textContent = error || (reason === 'ruleMatch' ? explanations[reason][verdict] : explanations[reason]);
  $('shell').setAttribute('opacity', verdict === 'deny' ? '0.4' : '1');
  const [x,y,w,h,r,angle] = verdict === 'gate' ? [17,27.5,30,9,4.5,-45]
    : verdict === 'deny' ? [28,16,8,32,4,0] : [15,27,34,10,5,0];
  for (const [key,value] of Object.entries({x,y,width:w,height:h,rx:r,transform:'rotate('+angle+' 32 32)'})) {
    $('cam').setAttribute(key, value);
  }
  $('cam').setAttribute('opacity', !verdict || verdict === 'hide' ? '0' : '1');
  $('estimate').textContent = !result ? '' : cost == null ? 'Unknown cost' : dollars(cost)+' estimate';
  $('cap').textContent = !result ? '' : cap == null ? 'No cap' : dollars(cap)+' cap';
  const ratio = !cost || !cap ? 0 : cap === '0' ? Number(cost !== '0') : Math.min(1, Number(cost)/Number(cap));
  $('bar').style.width = (100 * ratio) + '%';
}

function evaluate() {
  const request = {
    route: $('route').value, tool: $('tool').value,
    readOnlyHint: $('read').checked, destructiveHint: $('destructive').checked,
  };
  const needs = $('needs').value.split(',').map(name => name.trim()).filter(Boolean);
  if (needs.length) request.satisfiedNeeds = needs;
  if ($('cost').value.trim()) request.estimatedCost = $('cost').value.trim();
  let latch;
  try {
    latch = createLatch(JSON.parse($('policy').value));
    const result = latch.evaluate(request);
    render(result);
    $('code').textContent = 'latch.evaluate(' + JSON.stringify(request, null, 2) + ')\n\n' + JSON.stringify(result, null, 2);
  } catch (error) {
    render(null, error.message);
    $('code').textContent = 'No preview available.';
  } finally {
    latch?.close();
  }
}

function choose() {
  const example = $('example').value;
  $('route').value = 'github';
  $('needs').value = '';
  $('tool').value = example === 'over' ? 'read_issue' : example;
  $('read').checked = $('tool').value === 'read_issue';
  $('destructive').checked = example === 'delete_repository';
  $('cost').value = example === 'over' ? '0.050001' : '0.02';
  evaluate();
}

function reset() {
  $('policy').value = policy;
  $('example').value = 'delete_repository';
  choose();
}

try {
  init(Uint8Array.from(atob('WASM_BASE64'), c => c.charCodeAt(0)));
  $('example').addEventListener('change', choose);
  $('show').addEventListener('click', () => { $('sdk').open = true; });
  $('reset').addEventListener('click', reset);
  for (const id of ['route','tool','read','destructive','cost','needs','policy']) {
    $(id).addEventListener('input', evaluate);
  }
  reset();
} catch (error) {
  render(null, 'Could not start WebAssembly. ' + error.message);
}
