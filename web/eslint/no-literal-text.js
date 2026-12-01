// A string literal a person reads belongs in a locale catalog: this refuses it as JSX text and in the props that show
// text, so a moved screen stays translatable. Text without a letter (separators, punctuation, numbers) and the names
// in allowed (products, units) pass.
const props = new Set(['label', 'title', 'placeholder', 'description', 'aria-label']);
const allowed = new Set(['Andaru', 'Netplane']);

function prose(text) {
  const trimmed = text.trim();
  return /\p{L}/u.test(trimmed) && !allowed.has(trimmed);
}

// literal is the string an attribute value or expression holds as written, or undefined when it is computed.
function literal(node) {
  if (!node) return undefined;
  if (node.type === 'Literal' && typeof node.value === 'string') return node.value;
  if (node.type === 'TemplateLiteral' && node.expressions.length === 0) return node.quasis[0].value.cooked;
  if (node.type === 'JSXExpressionContainer') return literal(node.expression);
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
        const text = literal(node.expression);
        if (node.parent.type !== 'JSXAttribute' && text !== undefined && prose(text)) report(node, text);
      },
      JSXAttribute(node) {
        const text = literal(node.value);
        if (props.has(node.name.name) && text !== undefined && prose(text)) report(node, text);
      },
      // closeButtonProps={{ 'aria-label': 'Close' }} and the like.
      Property(node) {
        const key = node.key.type === 'Literal' ? node.key.value : node.key.name;
        const text = literal(node.value);
        if (props.has(key) && text !== undefined && prose(text) && node.parent.parent?.type === 'JSXExpressionContainer') report(node, text);
      },
    };
  },
};
