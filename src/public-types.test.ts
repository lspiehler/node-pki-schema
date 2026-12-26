import assert from 'node:assert/strict';
import { test } from 'node:test';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const root = fileURLToPath(new URL('..', import.meta.url)).replaceAll('\\', '/');

/** The declarations a consumer gets, made in memory from the sources, so a stale dist/ is never what is tested */
function declarations(): ts.Program {
  const { config } = ts.readConfigFile(`${root}tsconfig.build.json`, (file) => ts.sys.readFile(file)) as {
    config: object;
  };
  const { fileNames, options } = ts.parseJsonConfigFileContent(config, ts.sys, root);
  const emitted = new Map<string, string>();
  const write = (file: string, text: string) => emitted.set(file, text);
  ts.createProgram(fileNames, options).emit(undefined, write, undefined, true);
  const host = ts.createCompilerHost(options);
  host.readFile = (file) => emitted.get(file) ?? ts.sys.readFile(file);
  host.fileExists = (file) => emitted.has(file) || ts.sys.fileExists(file);
  host.directoryExists = undefined;
  return ts.createProgram([`${root}dist/index.d.ts`], { ...options, noEmit: true }, host);
}

// ADR 0005: a consumer can name everything the public names give it or take from it
test('every type a public name uses is public', () => {
  const program = declarations();
  const checker = program.getTypeChecker();
  const own = (node: ts.Node) => node.getSourceFile().fileName.startsWith(`${root}dist/`);
  const resolve = (symbol: ts.Symbol) =>
    symbol.flags & ts.SymbolFlags.Alias ? checker.getAliasedSymbol(symbol) : symbol;
  const [entry] = program.getRootFileNames().map((file) => program.getSourceFile(file));
  const module = entry && checker.getSymbolAtLocation(entry);
  assert.ok(module, 'dist/index.d.ts is a module');
  const open = new Set(checker.getExportsOfModule(module).map(resolve));
  assert.ok(open.size > 100, 'the public names are found');

  const hidden = new Set<string>();
  // a Set gives what is added while it is walked, so this reaches everything once
  const reached = new Set(open);
  for (const symbol of reached) {
    const visit = (node: ts.Node): void => {
      const name = ts.isTypeReferenceNode(node)
        ? node.typeName
        : ts.isImportTypeNode(node)
          ? node.qualifier
          : undefined;
      const value = ts.isTypeQueryNode(node) ? node.exprName : undefined;
      const used = name ?? value ?? (ts.isExpressionWithTypeArguments(node) ? node.expression : undefined);
      const found = used && checker.getSymbolAtLocation(used);
      if (found && !(found.flags & ts.SymbolFlags.TypeParameter)) {
        const target = resolve(found);
        if (target.declarations?.some(own)) {
          reached.add(target);
          // typeof a table is spelled out by the type that uses it, so nobody has to name the table
          if (value === undefined && !open.has(target)) hidden.add(`${target.name}, used by ${symbol.name}`);
        }
      }
      ts.forEachChild(node, visit);
    };
    symbol.declarations?.filter(own).forEach(visit);
  }
  assert.deepEqual([...hidden], []);
});
