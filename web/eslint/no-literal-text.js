// A string literal a person reads belongs in a locale catalog: this refuses it as JSX text and in the props that show
// text, so a moved screen stays translatable. Text without a letter (separators, punctuation, numbers) and the names
// in allowed (products, units) pass.
const props = new Set(['label', 'title', 'placeholder', 'description', 'aria-label', 'alt', 'error', 'message', 'notice']);
// State setters a screen shows text through: setError, setSaveNotice, setStatusMessage and the like.
const setter = /^set\w*(Error|Notice|Failure|Message|Status|Warning)$/;
const allowed = new Set(['Andaru', 'Netplane']);

function prose(text) {
  const trimmed = text.trim();
  return /\p{L}/u.test(trimmed) && !allowed.has(trimmed);
}

// written is the first prose written into a value: its strings, a template's fixed parts and the values in it, and
// the branches of ?: and && or ||, each on its own, so 'Andaru' in one branch passes; undefined when there is none.
function written(node) {
  if (!node) return undefined;
  switch (node.type) {
    case 'Literal':
      return typeof node.value === 'string' && prose(node.value) ? node.value : undefined;
    case 'TemplateLiteral':
      return node.quasis.map((q) => q.value.cooked).find(prose) ?? first(node.expressions);
    case 'JSXExpressionContainer':
      return written(node.expression);
    case 'ConditionalExpression':
      return first([node.consequent, node.alternate]);
    case 'LogicalExpression':
      return first([node.left, node.right]);
    default:
      return undefined;
  }
}

function first(nodes) {
  for (const node of nodes) {
    const text = written(node);
    if (text !== undefined) return text;
  }
  return undefined;
}

export default {
  meta: {
    type: 'problem',
    docs: { description: 'Refuse untranslated text in JSX' },
    messages: { text: 'Put "{{text}}" in web/src/locales/en.json and show it with t().' },
    schema: [],
  },
  create(context) {
    const report = (node, text) => context.report({ node, messageId: 'text', data: { text: text.trim().slice(0, 40) } });
    return {
      JSXText(node) {
        if (prose(node.value)) report(node, node.value);
      },
      JSXExpressionContainer(node) {
        const text = written(node.expression);
        if (node.parent.type !== 'JSXAttribute' && text !== undefined) report(node, text);
      },
      JSXAttribute(node) {
        const text = written(node.value);
        if (props.has(node.name.name) && text !== undefined) report(node, text);
      },
      CallExpression(node) {
        if (node.callee.type !== 'Identifier' || !setter.test(node.callee.name)) return;
        const text = written(node.arguments[0]);
        if (text !== undefined) report(node, text);
      },
      // closeButtonProps={{ 'aria-label': 'Close' }}, Select data and navigation entries: { label: 'System' }.
      Property(node) {
        if (node.computed && node.key.type !== 'Literal') return; // { [name]: 'x' } is not a label
        const key = node.key.type === 'Literal' ? node.key.value : node.key.name;
        const text = written(node.value);
        if (props.has(key) && text !== undefined) report(node, text);
      },
    };
  },
};
