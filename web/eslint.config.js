import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import tseslint from 'typescript-eslint';
import noLiteralText from './eslint/no-literal-text.js';

// Every source file's text goes through t() and src/locales. untranslated.json lists the files written before that
// rule; it only shrinks (src/i18n.test.ts holds it to that), and a new file is guarded from its first line.
import untranslated from './eslint/untranslated.json' with { type: 'json' };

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
		files: ['src/**/*.{ts,tsx}'],
		ignores: ['src/test/**', 'src/**/*.test.{ts,tsx}', ...untranslated],
		plugins: { andaru: { rules: { 'no-literal-text': noLiteralText } } },
		rules: { 'andaru/no-literal-text': 'error' },
	},
);
