import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import tseslint from 'typescript-eslint';
import noLiteralText from './eslint/no-literal-text.js';

// The files whose text has moved to src/locales; each screen joins as it moves.
import translated from './eslint/translated.json' with { type: 'json' };

export default tseslint.config(
  { ignores: ['dist', 'dist-netplane'] },
  ...tseslint.configs.recommended,
  reactHooks.configs.flat.recommended,
	{
		files: ['src/**/*.{ts,tsx}'],
		ignores: ['src/test/**'],
		plugins: { 'react-refresh': reactRefresh },
		rules: {
			'react-refresh/only-export-components': ['warn', { allowConstantExport: true }],
		},
	},
	{
		files: translated,
		plugins: { andaru: { rules: { 'no-literal-text': noLiteralText } } },
		rules: { 'andaru/no-literal-text': 'error' },
	},
);
