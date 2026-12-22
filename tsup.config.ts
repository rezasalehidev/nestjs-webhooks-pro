import { defineConfig } from 'tsup';

export default defineConfig({
  entry: {
    index: 'src/index.ts',
  },
  format: ['esm', 'cjs'],
  dts: true,
  sourcemap: true,
  clean: true,
  splitting: true,
  treeshake: true,
  external: ['@nestjs/common', '@nestjs/core', 'rxjs', 'reflect-metadata'],
  target: 'node18',
  platform: 'node',
});
