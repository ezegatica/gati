import { defineConfig } from 'tsup';

export default defineConfig([
	{
		entry: {
			index: 'src/index.ts',
			'nextjs/index': 'src/nextjs/index.ts',
		},
		format: ['esm', 'cjs'],
		dts: true,
		clean: true,
		sourcemap: true,
		splitting: false,
		external: ['react', 'react-dom', 'next', 'next/server', 'next/headers', 'next/navigation'],
	},
	{
		entry: {
			'react/index': 'src/react/index.tsx',
		},
		format: ['esm', 'cjs'],
		dts: true,
		clean: false,
		sourcemap: true,
		splitting: false,
		banner: {
			js: '"use client";',
		},
		external: ['react', 'react-dom'],
	},
]);
