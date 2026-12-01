// A string literal a person reads belongs in a locale catalog: this refuses it as JSX text and in the props that show
// text, so a moved screen stays translatable. Text without a letter (separators, punctuation, numbers) and the names
// in allowed (products, units) pass.
const props = new Set(['label', 'title', 'placeholder', 'description', 'aria-label', 'alt', 'error']);
const allowed = new Set(['Andaru', 'Netplane']);

function prose(text) {
  const trimmed = text.trim();
  return /\p{L}/u.test(trimmed) && !allowed.has(trimmed);
}

// literal is the text written into a value: its strings, the branches of ?: and && or ||, and a template's fixed
// parts, joined; undefined when nothing in it is written text.
function literal(node) {
  if (!node) return undefined;
  switch (node.type) {
    case 'Literal':
      return typeof node.value === 'string' ? node.value : undefined;
    case 'TemplateLiteral':
      return node.quasis.map((q) => q.value.cooked).join(' ');
    case 'JSXExpressionContainer':
      return literal(node.expression);
    case 'ConditionalExpression':
      return join(literal(node.consequent), literal(node.alternate));
    case 'LogicalExpression':
      return join(literal(node.left), literal(node.right));
    default:
      return undefined;
  }
}

function join(...texts) {
  const found = texts.filter((text) => text !== undefined);
  return found.length > 0 ? found.join(' ') : undefined;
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
        const text = literal(node.expression);
        if (node.parent.type !== 'JSXAttribute' && text !== undefined && prose(text)) report(node, text);
      },
      JSXAttribute(node) {
        const text = literal(node.value);
        if (props.has(node.name.name) && text !== undefined && prose(text)) report(node, text);
      },
      // closeButtonProps={{ 'aria-label': 'Close' }}, Select data and navigation entries: { label: 'System' }.
      Property(node) {
        if (node.computed && node.key.type !== 'Literal') return; // { [name]: 'x' } is not a label
        const key = node.key.type === 'Literal' ? node.key.value : node.key.name;
        const text = literal(node.value);
        if (props.has(key) && text !== undefined && prose(text)) report(node, text);
      },
    };
  },
};
