import reactHooks from 'eslint-plugin-react-hooks';
import reactRefresh from 'eslint-plugin-react-refresh';
import tseslint from 'typescript-eslint';
import noLiteralText from './eslint/no-literal-text.js';

// Every source file's text goes through t() and src/locales, a new file from its first line; tests alone are exempt.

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
		ignores: ['src/test/**', 'src/**/*.test.{ts,tsx}'],
		plugins: { andaru: { rules: { 'no-literal-text': noLiteralText } } },
		rules: { 'andaru/no-literal-text': 'error' },
	},
);
