import type { Outcome, Shape } from './harness';
// @ts-expect-error built by build.mjs from metorial/outpost at a664c95
import { run as runHead, TOOL_CALL } from './head.js';
// @ts-expect-error built by build.mjs from the same commit with the patch applied
import { run as runFixed } from './fixed.js';

const SHAPES: Shape[] = ['single', 'batch', 'gzip'];
const versions: [string, (shape: Shape) => Promise<Outcome>][] = [
  ['head', runHead],
  ['fixed', runFixed]
];

const requestText = (shape: Shape): string => {
  const headers = ['POST /connect/mcp/demo', 'Authorization: Bearer demo', 'Content-Type: application/json'];
  if (shape === 'gzip') headers.push('Content-Encoding: gzip');
  const json = JSON.stringify(shape === 'batch' ? [TOOL_CALL] : TOOL_CALL);
  return `${headers.join('\n')}\n\n${shape === 'gzip' ? `gzip(${json})` : json}`;
};

const verdict = (outcome: Outcome): string => {
  if (outcome.toolRan > 0) return 'delete_database ran';
  if (outcome.middlewareSaw > 0) return 'Blocked by the middleware';
  return `Refused with ${outcome.status}, nothing forwarded`;
};

const element = (tag: string, text: string, className = ''): HTMLElement => {
  const node = document.createElement(tag);
  node.textContent = text;
  if (className) node.className = className;
  return node;
};

const show = (id: string, outcome: Outcome): void => {
  const facts = document.createElement('dl');
  for (const [label, value] of [
    ['Messages the middleware saw', outcome.middlewareSaw],
    ['Requests forwarded upstream', outcome.forwarded],
    ['Response status', outcome.status]
  ] as const)
    facts.append(element('dt', label), element('dd', String(value)));

  document
    .querySelector(`#${id} .outcome`)!
    .replaceChildren(
      element('p', verdict(outcome), `verdict ${outcome.toolRan > 0 ? 'ran' : 'stopped'}`),
      facts,
      element('pre', outcome.body)
    );
};

let latest = 0;
const send = async (shape: Shape): Promise<void> => {
  const turn = ++latest;
  for (const button of document.querySelectorAll<HTMLButtonElement>('[data-shape]'))
    button.setAttribute('aria-pressed', String(button.dataset.shape === shape));
  document.querySelector('#request')!.textContent = requestText(shape);

  for (const [id, run] of versions) {
    try {
      const outcome = await run(shape);
      if (turn === latest) show(id, outcome);
    } catch (error) {
      if (turn === latest)
        document.querySelector(`#${id} .outcome`)!.replaceChildren(element('p', `Could not run in this browser. ${error}`));
    }
  }
};

for (const button of document.querySelectorAll<HTMLButtonElement>('[data-shape]'))
  button.addEventListener('click', () => void send(button.dataset.shape as Shape));

const asked = new URLSearchParams(location.search).get('call') as Shape;
void send(SHAPES.includes(asked) ? asked : 'batch');
