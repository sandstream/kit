/**
 * Nesting depth and cognitive complexity of one measured body, from the TypeScript syntax tree.
 *
 * Cognitive complexity follows G. Ann Campbell, "Cognitive Complexity: A new way of measuring
 * understandability" (SonarSource white paper):
 * - +1 for `if`, `else if`, `else`, `?:`, `switch`, every loop, `catch`, a labelled `break` or
 *   `continue`, each run of like binary logical operators (`&&`, `||`, `??`), and recursion;
 * - `if`, `?:`, `switch`, loops and `catch` add their nesting level on top;
 * - nesting rises inside `if`/`else if`/`else`, `?:`, `switch`, loops and `catch`.
 *
 * One deviation, so that each body is measured once, as kit's CCN is: a nested function or class
 * member is its own body. The paper adds a lambda's structures to the enclosing method one level
 * deeper; here they count only in the lambda's own body. Recursion is counted for a direct call to
 * the body's own name; the paper's longer recursion cycles need a call graph and are not counted.
 *
 * Nesting depth is the deepest nesting level a nesting structure sits at, counting from 1: an
 * `if` in a `for` in a function is 2. A body with no such structure has depth 0.
 */
import type * as TypeScript from "typescript";
import type { Compiler } from "./standards-javascript-worker-protocol.js";
import { functionNode, isErased } from "./standards-javascript-worker-syntax.js";

export interface StructureMetric {
  nesting: number;
  cognitive: number;
}

class Walker {
  cognitive = 0;
  nesting = 0;
  private recursive = false;

  constructor(
    private readonly api: Compiler,
    private readonly self: string | undefined,
  ) {}

  /** A structure that adds its nesting level and nests what it guards. */
  private structure(level: number): void {
    this.cognitive += 1 + level;
    this.nesting = Math.max(this.nesting, level + 1);
  }

  private ifStatement(node: TypeScript.IfStatement, level: number, elseIf: boolean): void {
    if (elseIf) {
      this.cognitive += 1;
      this.nesting = Math.max(this.nesting, level + 1);
    } else this.structure(level);
    this.visit(node.expression, level);
    this.visit(node.thenStatement, level + 1);
    const otherwise = node.elseStatement;
    if (!otherwise) return;
    if (this.api.isIfStatement(otherwise)) return this.ifStatement(otherwise, level, true);
    this.cognitive += 1;
    this.visit(otherwise, level + 1);
  }

  private loop(node: TypeScript.IterationStatement, level: number): void {
    this.structure(level);
    this.api.forEachChild(node, (child) => {
      this.visit(child, child === node.statement ? level + 1 : level);
    });
  }

  private logical(node: TypeScript.Node): boolean {
    const k = this.api.SyntaxKind;
    return (
      this.api.isBinaryExpression(node) &&
      [k.AmpersandAmpersandToken, k.BarBarToken, k.QuestionQuestionToken].includes(
        node.operatorToken.kind,
      )
    );
  }

  private unwrap(node: TypeScript.Node): TypeScript.Node {
    let current = node;
    while (this.api.isParenthesizedExpression(current)) current = current.expression;
    return current;
  }

  /** The operators of a logical chain in source order, through parentheses. */
  private operators(
    node: TypeScript.Node,
    out: TypeScript.SyntaxKind[],
    leaves: TypeScript.Node[],
  ) {
    const inner = this.unwrap(node);
    if (!this.logical(inner)) {
      leaves.push(inner);
      return;
    }
    const binary = inner as TypeScript.BinaryExpression;
    this.operators(binary.left, out, leaves);
    out.push(binary.operatorToken.kind);
    this.operators(binary.right, out, leaves);
  }

  private chain(node: TypeScript.BinaryExpression, level: number): void {
    const operators: TypeScript.SyntaxKind[] = [];
    const leaves: TypeScript.Node[] = [];
    this.operators(node, operators, leaves);
    this.cognitive += operators.filter((op, i) => i === 0 || op !== operators[i - 1]).length;
    for (const leaf of leaves) this.visit(leaf, level);
  }

  private tryStatement(node: TypeScript.TryStatement, level: number): void {
    this.visit(node.tryBlock, level);
    if (node.catchClause) {
      this.structure(level);
      this.visit(node.catchClause.block, level + 1);
    }
    if (node.finallyBlock) this.visit(node.finallyBlock, level);
  }

  private nested(node: TypeScript.Node): boolean {
    const api = this.api;
    return (
      functionNode(api, node) ||
      api.isPropertyDeclaration(node) ||
      api.isClassStaticBlockDeclaration(node) ||
      isErased(api, node)
    );
  }

  private jump(node: TypeScript.Node): boolean {
    return (
      (this.api.isBreakStatement(node) || this.api.isContinueStatement(node)) &&
      node.label !== undefined
    );
  }

  private call(node: TypeScript.Node): void {
    if (!this.self || !this.api.isCallExpression(node)) return;
    const callee = node.expression;
    if (this.api.isIdentifier(callee) && callee.text === this.self) this.recursive = true;
  }

  visit(node: TypeScript.Node, level: number): void {
    const api = this.api;
    if (this.nested(node)) return;
    if (api.isIfStatement(node)) return this.ifStatement(node, level, false);
    if (api.isIterationStatement(node, false)) return this.loop(node, level);
    if (api.isTryStatement(node)) return this.tryStatement(node, level);
    if (api.isSwitchStatement(node)) {
      this.structure(level);
      this.visit(node.expression, level);
      this.visit(node.caseBlock, level + 1);
      return;
    }
    if (api.isConditionalExpression(node)) {
      this.structure(level);
      this.visit(node.condition, level);
      this.visit(node.whenTrue, level + 1);
      this.visit(node.whenFalse, level + 1);
      return;
    }
    if (this.logical(node)) return this.chain(node as TypeScript.BinaryExpression, level);
    if (this.jump(node)) this.cognitive += 1;
    this.call(node);
    api.forEachChild(node, (child) => {
      this.visit(child, level);
    });
  }

  result(): StructureMetric {
    return { nesting: this.nesting, cognitive: this.cognitive + (this.recursive ? 1 : 0) };
  }
}

/** The nodes a body's structures are read from: never the body node, which may be nested. */
function roots(api: Compiler, node: TypeScript.Node): readonly TypeScript.Node[] {
  if (api.isSourceFile(node)) return node.statements;
  if (api.isClassStaticBlockDeclaration(node)) return [node.body];
  if (functionNode(api, node)) return node.body ? [node.body] : [];
  return [node];
}

/** Measure one body. `self` is the name a direct recursive call would use. */
export function measureStructure(
  api: Compiler,
  node: TypeScript.Node,
  self?: string,
): StructureMetric {
  const walker = new Walker(api, self && /^[A-Za-z_$][\w$]*$/.test(self) ? self : undefined);
  // A function initializer is its own function body, so the initializer itself scores 0.
  for (const root of roots(api, node)) walker.visit(root, 0);
  return walker.result();
}
