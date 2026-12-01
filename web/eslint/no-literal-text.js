// Text a person reads belongs in a locale catalog. This refuses it where it is shown: as JSX text, in the props and
// object keys that hold text, and passed to the setters screens show text through. Anywhere else, it refuses a string
// that reads as a sentence, so a message returned from a helper is caught too. Text without a letter (separators,
// punctuation, numbers) and the product names in allowed pass.
const props = new Set(['label', 'title', 'placeholder', 'description', 'aria-label', 'alt', 'error', 'message', 'notice']);
// State setters a screen shows text through: setError, setSaveNotice, setErrors, form.setFieldError and the like.
const setter = /^set\w*(Error|Notice|Failure|Message|Warning)s?$/;
const allowed = new Set(['Andaru', 'Netplane', '802.3ad (LACP)']);

// Text without a lowercase letter is an acronym or a code (PPP, SLAAC, UTC (+00:00)), never translated.
function prose(text) {
  const trimmed = text.trim();
  return /\p{Ll}/u.test(trimmed) && !allowed.has(trimmed);
}

// sentence is text that reads as words for a person: a capitalised word, then another word. Spaced data such as SVG
// path commands (M3 3h10) or identifiers is not.
function sentence(text) {
  const trimmed = text.trim();
  return /^\p{Lu}\p{Ll}+\b/u.test(trimmed) && /\s\p{L}{2,}/u.test(trimmed) && !allowed.has(trimmed);
}

// notShown says a literal's place makes it something other than text for a person: a module path, a t() key, a log
// line, a type, a non-text JSX prop such as className, or an object key.
function notShown(node) {
  const parent = node.parent;
  switch (parent.type) {
    case 'ImportDeclaration':
    case 'ExportNamedDeclaration':
    case 'ExportAllDeclaration':
    case 'ImportExpression':
    case 'TSLiteralType':
    case 'TSExternalModuleReference':
      return true;
    case 'Property':
      return parent.key === node;
    case 'JSXAttribute':
      return !props.has(parent.name.name);
    case 'CallExpression': {
      const callee = parent.callee;
      return (callee.type === 'Identifier' && callee.name === 't')
        || (callee.type === 'MemberExpression' && callee.object.type === 'Identifier' && callee.object.name === 'console');
    }
    default:
      return false;
  }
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
    docs: { description: 'Refuse text a person reads that does not come from t()' },
    messages: { text: 'Put "{{text}}" in web/src/locales/en.json and show it with t().' },
    schema: [],
  },
  create(context) {
    // A literal inside a value already reported is not reported again.
    const reported = [];
    const report = (node, text) => {
      reported.push(node.range);
      context.report({ node, messageId: 'text', data: { text: text.trim().slice(0, 40) } });
    };
    const inReported = (node) => reported.some(([start, end]) => node.range[0] >= start && node.range[1] <= end);
    const loose = (node, text) => {
      if (!inReported(node) && !notShown(node) && sentence(text)) report(node, text);
    };
    return {
      Literal(node) {
        if (typeof node.value === 'string') loose(node, node.value);
      },
      TemplateLiteral(node) {
        // The fixed parts read together, a stand-in for each value: `This ${what} was changed` is a sentence.
        const text = node.quasis.map((q) => q.value.cooked).join(' value ');
        if (sentence(text)) loose(node, text);
      },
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
        const callee = node.callee.type === 'MemberExpression' ? node.callee.property : node.callee;
        if (callee.type !== 'Identifier' || !setter.test(callee.name)) return;
        // form.setFieldError(field, text): the text is the last argument.
        const text = written(node.arguments.at(-1));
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
