// SPDX-FileCopyrightText: 2026 Travis Post <post.travis@gmail.com>
//
// SPDX-License-Identifier: GPL-3.0-or-later

//! Shared Python recursion budget for `setup.py` and Tier D (SEC-017).

use ruff_python_ast::token::TokenKind;
use ruff_python_ast::{
    ExceptHandler, Expr, InterpolatedStringElement, MappingPatternItem,
    ModModule, Pattern, PatternOrKeyword, Stmt, TypeParam,
};
use ruff_python_parser::lexer::{Lexer, lex};
use ruff_python_parser::{Mode, ParseError, Parsed, parse_module};

use super::setup_py::SETUP_PY_MAX_NESTING;

/// Fresh stack segment size used when dropping an over-limit AST.
const STACK_GROW_SIZE: usize = 1024 * 1024;
/// Stack bytes reserved per AST level while dropping a rejected tree.
///
/// Recursive `Drop` of a postfix chain overflowed an 8 MiB stack near
/// 180000 levels in release builds. 8 KiB per level leaves margin for
/// debug and ASan frames.
const DROP_STACK_PER_LEVEL: usize = 8 * 1024;

/// Failure from [`parse_guarded_module`].
#[derive(Debug)]
pub(crate) enum GuardedParseError {
    /// Source exceeds [`SETUP_PY_MAX_NESTING`].
    OverLimit,
    /// Ruff rejected the module.
    Parse(ParseError),
}

/// Parse a module after applying the shared recursion budget.
pub(crate) fn parse_guarded_module(
    content: &str,
) -> Result<Parsed<ModModule>, GuardedParseError> {
    if lexer_recursion_depth(content) > SETUP_PY_MAX_NESTING {
        return Err(GuardedParseError::OverLimit);
    }
    let parsed = parse_module(content).map_err(GuardedParseError::Parse)?;
    let depth = ast_recursion_depth(parsed.syntax());
    if depth > SETUP_PY_MAX_NESTING {
        drop_on_grown_stack(parsed, depth);
        return Err(GuardedParseError::OverLimit);
    }
    Ok(parsed)
}

fn drop_on_grown_stack<T>(value: T, depth: usize) {
    let stack_size = depth
        .saturating_mul(DROP_STACK_PER_LEVEL)
        .max(STACK_GROW_SIZE);
    // Always use a fresh stack. `maybe_grow` keeps the current stack when
    // more than the red zone remains, which is not enough for a deep drop.
    stacker::grow(stack_size, || drop(value));
}

fn lexer_recursion_depth(content: &str) -> usize {
    let mut lexer = lex(content, Mode::Module);
    let mut budget = LexerBudget::new();
    let mut pending_else = false;

    loop {
        let kind = next_significant(&mut lexer);
        if pending_else {
            pending_else = false;
            if kind != TokenKind::Colon {
                budget.if_tails += 1;
                budget.observe(budget.if_tails);
            }
            budget.reset_expression_chains();
            budget.expect_prefix = true;
        }
        if kind.is_eof() {
            break;
        }
        match kind {
            TokenKind::Newline | TokenKind::Semi => {
                budget.reset_expression_chains();
                budget.if_tails = 0;
                budget.expect_prefix = true;
            }
            TokenKind::Indent => {
                budget.indent += 1;
                budget.observe(budget.indent);
            }
            TokenKind::Dedent => {
                budget.indent = budget.indent.saturating_sub(1);
            }
            TokenKind::Lpar | TokenKind::Lsqb => {
                let postfix = !budget.expect_prefix;
                budget.delim += 1;
                budget.observe(budget.delim);
                if postfix {
                    budget.postfix += 1;
                    budget.observe(budget.postfix);
                    budget.prefix = 0;
                    budget.binary_operands = 0;
                    budget.lambdas = 0;
                } else {
                    budget.reset_expression_chains();
                }
                budget.expect_prefix = true;
            }
            TokenKind::Lbrace => {
                budget.delim += 1;
                budget.observe(budget.delim);
                budget.reset_expression_chains();
                budget.expect_prefix = true;
            }
            TokenKind::Dot => {
                budget.postfix += 1;
                budget.observe(budget.postfix);
                budget.prefix = 0;
                budget.binary_operands = 0;
                budget.expect_prefix = true;
            }
            TokenKind::Rpar | TokenKind::Rsqb | TokenKind::Rbrace => {
                budget.delim = budget.delim.saturating_sub(1);
                budget.mark_operand();
            }
            TokenKind::FStringEnd | TokenKind::TStringEnd => {
                budget.mark_operand();
            }
            TokenKind::Comma | TokenKind::Equal | TokenKind::ColonEqual => {
                budget.reset_expression_chains();
                budget.if_tails = 0;
                budget.expect_prefix = true;
            }
            TokenKind::Colon => {
                // Keep the lambda counter: `lambda:` colons separate a
                // lambda chain, and resetting here hid that depth.
                budget.prefix = 0;
                budget.binary_operands = 0;
                budget.postfix = 0;
                budget.expect_prefix = true;
            }
            TokenKind::Else => {
                pending_else = true;
            }
            TokenKind::Lambda => {
                budget.lambdas += 1;
                budget.observe(budget.lambdas);
                budget.prefix = 0;
                budget.expect_prefix = true;
            }
            TokenKind::If
            | TokenKind::And
            | TokenKind::Or
            | TokenKind::Return
            | TokenKind::Yield
            | TokenKind::In
            | TokenKind::Is => {
                budget.prefix = 0;
                budget.binary_operands = 0;
                budget.expect_prefix = true;
            }
            kind if is_prefix_op(kind) && budget.expect_prefix => {
                budget.prefix += 1;
                budget.observe(budget.prefix);
            }
            kind if is_binary_op(kind) && !budget.expect_prefix => {
                if budget.binary_operands == 0 {
                    budget.binary_operands = 1;
                }
                budget.binary_operands += 1;
                budget.observe(budget.binary_operands);
                budget.prefix = 0;
                budget.expect_prefix = true;
            }
            kind if is_operand(kind) => {
                budget.mark_operand();
            }
            TokenKind::Unknown => {
                // Fail closed: keep scanning remaining tokens.
            }
            _ => {}
        }
    }

    budget.max_depth
}

struct LexerBudget {
    max_depth: usize,
    delim: usize,
    indent: usize,
    prefix: usize,
    lambdas: usize,
    binary_operands: usize,
    if_tails: usize,
    postfix: usize,
    expect_prefix: bool,
}

impl LexerBudget {
    fn new() -> Self {
        Self {
            max_depth: 0,
            delim: 0,
            indent: 0,
            prefix: 0,
            lambdas: 0,
            binary_operands: 0,
            if_tails: 0,
            postfix: 0,
            expect_prefix: true,
        }
    }

    fn observe(&mut self, depth: usize) {
        self.max_depth = self.max_depth.max(depth);
    }

    fn reset_expression_chains(&mut self) {
        self.prefix = 0;
        self.binary_operands = 0;
        self.lambdas = 0;
        self.postfix = 0;
    }

    fn mark_operand(&mut self) {
        if self.binary_operands == 0 {
            self.binary_operands = 1;
        }
        self.prefix = 0;
        self.expect_prefix = false;
    }
}

fn next_significant(lexer: &mut Lexer<'_>) -> TokenKind {
    loop {
        let kind = lexer.next_token();
        if matches!(kind, TokenKind::Comment | TokenKind::NonLogicalNewline) {
            continue;
        }
        return kind;
    }
}

fn is_prefix_op(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Minus
            | TokenKind::Plus
            | TokenKind::Tilde
            | TokenKind::Not
            | TokenKind::Await
            | TokenKind::Star
            | TokenKind::DoubleStar
    )
}

fn is_binary_op(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Plus
            | TokenKind::Minus
            | TokenKind::Star
            | TokenKind::Slash
            | TokenKind::DoubleSlash
            | TokenKind::Percent
            | TokenKind::Vbar
            | TokenKind::Amper
            | TokenKind::CircumFlex
            | TokenKind::LeftShift
            | TokenKind::RightShift
            | TokenKind::DoubleStar
            | TokenKind::At
    )
}

fn is_operand(kind: TokenKind) -> bool {
    matches!(
        kind,
        TokenKind::Identifier
            | TokenKind::Int
            | TokenKind::Float
            | TokenKind::Complex
            | TokenKind::String
            | TokenKind::True
            | TokenKind::False
            | TokenKind::None
            | TokenKind::Ellipsis
    )
}

enum AstNode<'a> {
    Stmt(&'a Stmt),
    Expr(&'a Expr),
    Pattern(&'a Pattern),
}

fn ast_recursion_depth(module: &ModModule) -> usize {
    let mut max_depth = 0usize;
    let mut stack: Vec<(AstNode<'_>, usize)> = module
        .body
        .iter()
        .map(|stmt| (AstNode::Stmt(stmt), 1))
        .collect();

    while let Some((node, depth)) = stack.pop() {
        max_depth = max_depth.max(depth);
        match node {
            AstNode::Stmt(stmt) => {
                push_stmt_children(stmt, depth, &mut stack);
            }
            AstNode::Expr(expr) => {
                push_expr_children(expr, depth, &mut stack);
            }
            AstNode::Pattern(pattern) => {
                push_pattern_children(pattern, depth, &mut stack);
            }
        }
    }
    max_depth
}

fn push_stmt_children<'a>(
    stmt: &'a Stmt,
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    let child = depth + 1;
    match stmt {
        Stmt::FunctionDef(def) => {
            for decorator in &def.decorator_list {
                stack.push((AstNode::Expr(&decorator.expression), child));
            }
            if let Some(type_params) = &def.type_params {
                push_type_params(type_params, child, stack);
            }
            push_parameters(&def.parameters, child, stack);
            if let Some(returns) = &def.returns {
                stack.push((AstNode::Expr(returns), child));
            }
            push_body(&def.body, child, stack);
        }
        Stmt::ClassDef(def) => {
            for decorator in &def.decorator_list {
                stack.push((AstNode::Expr(&decorator.expression), child));
            }
            if let Some(arguments) = &def.arguments {
                push_arguments(arguments, child, stack);
            }
            if let Some(type_params) = &def.type_params {
                push_type_params(type_params, child, stack);
            }
            push_body(&def.body, child, stack);
        }
        Stmt::Return(stmt) => {
            if let Some(value) = &stmt.value {
                stack.push((AstNode::Expr(value), child));
            }
        }
        Stmt::Delete(stmt) => {
            for target in &stmt.targets {
                stack.push((AstNode::Expr(target), child));
            }
        }
        Stmt::TypeAlias(stmt) => {
            stack.push((AstNode::Expr(&stmt.name), child));
            if let Some(type_params) = &stmt.type_params {
                push_type_params(type_params, child, stack);
            }
            stack.push((AstNode::Expr(&stmt.value), child));
        }
        Stmt::Assign(stmt) => {
            for target in &stmt.targets {
                stack.push((AstNode::Expr(target), child));
            }
            stack.push((AstNode::Expr(&stmt.value), child));
        }
        Stmt::AugAssign(stmt) => {
            stack.push((AstNode::Expr(&stmt.target), child));
            stack.push((AstNode::Expr(&stmt.value), child));
        }
        Stmt::AnnAssign(stmt) => {
            stack.push((AstNode::Expr(&stmt.target), child));
            stack.push((AstNode::Expr(&stmt.annotation), child));
            if let Some(value) = &stmt.value {
                stack.push((AstNode::Expr(value), child));
            }
        }
        Stmt::For(stmt) => {
            stack.push((AstNode::Expr(&stmt.target), child));
            stack.push((AstNode::Expr(&stmt.iter), child));
            push_body(&stmt.body, child, stack);
            push_body(&stmt.orelse, child, stack);
        }
        Stmt::While(stmt) => {
            stack.push((AstNode::Expr(&stmt.test), child));
            push_body(&stmt.body, child, stack);
            push_body(&stmt.orelse, child, stack);
        }
        Stmt::If(stmt) => {
            stack.push((AstNode::Expr(&stmt.test), child));
            push_body(&stmt.body, child, stack);
            for clause in &stmt.elif_else_clauses {
                if let Some(test) = &clause.test {
                    stack.push((AstNode::Expr(test), child));
                }
                push_body(&clause.body, child, stack);
            }
        }
        Stmt::With(stmt) => {
            for item in &stmt.items {
                stack.push((AstNode::Expr(&item.context_expr), child));
                if let Some(vars) = &item.optional_vars {
                    stack.push((AstNode::Expr(vars), child));
                }
            }
            push_body(&stmt.body, child, stack);
        }
        Stmt::Match(stmt) => {
            stack.push((AstNode::Expr(&stmt.subject), child));
            for case in &stmt.cases {
                stack.push((AstNode::Pattern(&case.pattern), child));
                if let Some(guard) = &case.guard {
                    stack.push((AstNode::Expr(guard), child));
                }
                push_body(&case.body, child, stack);
            }
        }
        Stmt::Raise(stmt) => {
            if let Some(exc) = &stmt.exc {
                stack.push((AstNode::Expr(exc), child));
            }
            if let Some(cause) = &stmt.cause {
                stack.push((AstNode::Expr(cause), child));
            }
        }
        Stmt::Try(stmt) => {
            push_body(&stmt.body, child, stack);
            for handler in &stmt.handlers {
                let ExceptHandler::ExceptHandler(handler) = handler;
                if let Some(type_) = &handler.type_ {
                    stack.push((AstNode::Expr(type_), child));
                }
                push_body(&handler.body, child, stack);
            }
            push_body(&stmt.orelse, child, stack);
            push_body(&stmt.finalbody, child, stack);
        }
        Stmt::Assert(stmt) => {
            stack.push((AstNode::Expr(&stmt.test), child));
            if let Some(msg) = &stmt.msg {
                stack.push((AstNode::Expr(msg), child));
            }
        }
        Stmt::Expr(stmt) => {
            stack.push((AstNode::Expr(&stmt.value), child));
        }
        Stmt::Import(_)
        | Stmt::ImportFrom(_)
        | Stmt::Global(_)
        | Stmt::Nonlocal(_)
        | Stmt::Pass(_)
        | Stmt::Break(_)
        | Stmt::Continue(_)
        | Stmt::IpyEscapeCommand(_) => {}
    }
}

fn push_expr_children<'a>(
    expr: &'a Expr,
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    let child = depth + 1;
    match expr {
        Expr::BoolOp(expr) => {
            for value in &expr.values {
                stack.push((AstNode::Expr(value), child));
            }
        }
        Expr::Named(expr) => {
            stack.push((AstNode::Expr(&expr.target), child));
            stack.push((AstNode::Expr(&expr.value), child));
        }
        Expr::BinOp(expr) => {
            stack.push((AstNode::Expr(&expr.left), child));
            stack.push((AstNode::Expr(&expr.right), child));
        }
        Expr::UnaryOp(expr) => {
            stack.push((AstNode::Expr(&expr.operand), child));
        }
        Expr::Lambda(expr) => {
            if let Some(parameters) = &expr.parameters {
                push_parameters(parameters, child, stack);
            }
            stack.push((AstNode::Expr(&expr.body), child));
        }
        Expr::If(expr) => {
            stack.push((AstNode::Expr(&expr.test), child));
            stack.push((AstNode::Expr(&expr.body), child));
            stack.push((AstNode::Expr(&expr.orelse), child));
        }
        Expr::Dict(expr) => {
            for item in &expr.items {
                if let Some(key) = &item.key {
                    stack.push((AstNode::Expr(key), child));
                }
                stack.push((AstNode::Expr(&item.value), child));
            }
        }
        Expr::Set(expr) => {
            for elt in &expr.elts {
                stack.push((AstNode::Expr(elt), child));
            }
        }
        Expr::ListComp(expr) => {
            stack.push((AstNode::Expr(&expr.elt), child));
            push_generators(&expr.generators, child, stack);
        }
        Expr::SetComp(expr) => {
            stack.push((AstNode::Expr(&expr.elt), child));
            push_generators(&expr.generators, child, stack);
        }
        Expr::DictComp(expr) => {
            if let Some(key) = &expr.key {
                stack.push((AstNode::Expr(key), child));
            }
            stack.push((AstNode::Expr(&expr.value), child));
            push_generators(&expr.generators, child, stack);
        }
        Expr::Generator(expr) => {
            stack.push((AstNode::Expr(&expr.elt), child));
            push_generators(&expr.generators, child, stack);
        }
        Expr::Await(expr) => {
            stack.push((AstNode::Expr(&expr.value), child));
        }
        Expr::Yield(expr) => {
            if let Some(value) = &expr.value {
                stack.push((AstNode::Expr(value), child));
            }
        }
        Expr::YieldFrom(expr) => {
            stack.push((AstNode::Expr(&expr.value), child));
        }
        Expr::Compare(expr) => {
            for operand in expr.operands.iter() {
                stack.push((AstNode::Expr(operand), child));
            }
        }
        Expr::Call(expr) => {
            stack.push((AstNode::Expr(&expr.func), child));
            push_arguments(&expr.arguments, child, stack);
        }
        Expr::FString(expr) => {
            push_interpolated(expr.value.elements(), child, stack);
        }
        Expr::TString(expr) => {
            push_interpolated(expr.value.elements(), child, stack);
        }
        Expr::Attribute(expr) => {
            stack.push((AstNode::Expr(&expr.value), child));
        }
        Expr::Subscript(expr) => {
            stack.push((AstNode::Expr(&expr.value), child));
            stack.push((AstNode::Expr(&expr.slice), child));
        }
        Expr::Starred(expr) => {
            stack.push((AstNode::Expr(&expr.value), child));
        }
        Expr::List(expr) => {
            for elt in &expr.elts {
                stack.push((AstNode::Expr(elt), child));
            }
        }
        Expr::Tuple(expr) => {
            for elt in &expr.elts {
                stack.push((AstNode::Expr(elt), child));
            }
        }
        Expr::Slice(expr) => {
            if let Some(lower) = &expr.lower {
                stack.push((AstNode::Expr(lower), child));
            }
            if let Some(upper) = &expr.upper {
                stack.push((AstNode::Expr(upper), child));
            }
            if let Some(step) = &expr.step {
                stack.push((AstNode::Expr(step), child));
            }
        }
        Expr::StringLiteral(_)
        | Expr::BytesLiteral(_)
        | Expr::NumberLiteral(_)
        | Expr::BooleanLiteral(_)
        | Expr::NoneLiteral(_)
        | Expr::EllipsisLiteral(_)
        | Expr::Name(_)
        | Expr::IpyEscapeCommand(_) => {}
    }
}

fn push_pattern_children<'a>(
    pattern: &'a Pattern,
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    let child = depth + 1;
    match pattern {
        Pattern::MatchValue(pattern) => {
            stack.push((AstNode::Expr(&pattern.value), child));
        }
        Pattern::MatchSequence(pattern) => {
            for nested in &pattern.patterns {
                stack.push((AstNode::Pattern(nested), child));
            }
        }
        Pattern::MatchMapping(pattern) => {
            for item in &pattern.items {
                match item {
                    MappingPatternItem::KeyPatternPair { key, pattern } => {
                        stack.push((AstNode::Expr(key), child));
                        stack.push((AstNode::Pattern(pattern), child));
                    }
                    MappingPatternItem::Rest(_) => {}
                }
            }
        }
        Pattern::MatchClass(pattern) => {
            stack.push((AstNode::Expr(&pattern.cls), child));
            for item in pattern.arguments.items.iter() {
                let nested = match item {
                    PatternOrKeyword::Pattern(nested) => nested,
                    PatternOrKeyword::Keyword(keyword) => &keyword.pattern,
                };
                stack.push((AstNode::Pattern(nested), child));
            }
        }
        Pattern::MatchAs(pattern) => {
            if let Some(nested) = &pattern.pattern {
                stack.push((AstNode::Pattern(nested), child));
            }
        }
        Pattern::MatchOr(pattern) => {
            for nested in &pattern.patterns {
                stack.push((AstNode::Pattern(nested), child));
            }
        }
        Pattern::MatchSingleton(_) | Pattern::MatchStar(_) => {}
    }
}

fn push_body<'a>(
    body: &'a [Stmt],
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    for stmt in body {
        stack.push((AstNode::Stmt(stmt), depth));
    }
}

fn push_arguments<'a>(
    arguments: &'a ruff_python_ast::Arguments,
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    for arg in &arguments.args {
        stack.push((AstNode::Expr(arg), depth));
    }
    for keyword in &arguments.keywords {
        stack.push((AstNode::Expr(&keyword.value), depth));
    }
}

fn push_parameters<'a>(
    parameters: &'a ruff_python_ast::Parameters,
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    for param in parameters.iter() {
        if let Some(annotation) = param.annotation() {
            stack.push((AstNode::Expr(annotation), depth));
        }
        if let Some(default) = param.default() {
            stack.push((AstNode::Expr(default), depth));
        }
    }
}

fn push_type_params<'a>(
    type_params: &'a ruff_python_ast::TypeParams,
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    for param in type_params.iter() {
        match param {
            TypeParam::TypeVar(param) => {
                if let Some(bound) = &param.bound {
                    stack.push((AstNode::Expr(bound), depth));
                }
                if let Some(default) = &param.default {
                    stack.push((AstNode::Expr(default), depth));
                }
            }
            TypeParam::TypeVarTuple(param) => {
                if let Some(default) = &param.default {
                    stack.push((AstNode::Expr(default), depth));
                }
            }
            TypeParam::ParamSpec(param) => {
                if let Some(default) = &param.default {
                    stack.push((AstNode::Expr(default), depth));
                }
            }
        }
    }
}

fn push_generators<'a>(
    generators: &'a [ruff_python_ast::Comprehension],
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    for generator in generators {
        stack.push((AstNode::Expr(&generator.target), depth));
        stack.push((AstNode::Expr(&generator.iter), depth));
        for cond in &generator.ifs {
            stack.push((AstNode::Expr(cond), depth));
        }
    }
}

fn push_interpolated<'a>(
    elements: impl Iterator<Item = &'a InterpolatedStringElement>,
    depth: usize,
    stack: &mut Vec<(AstNode<'a>, usize)>,
) {
    for element in elements {
        if let InterpolatedStringElement::Interpolation(interp) = element {
            stack.push((AstNode::Expr(&interp.expression), depth));
            if let Some(spec) = &interp.format_spec {
                push_interpolated(spec.elements.iter(), depth + 1, stack);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lexer_counts_empty_quote_nested_lists() {
        let src = format!(
            "x=''\ny={}1{}\n",
            "[".repeat(SETUP_PY_MAX_NESTING + 1),
            "]".repeat(SETUP_PY_MAX_NESTING + 1)
        );
        assert!(lexer_recursion_depth(&src) > SETUP_PY_MAX_NESTING);
    }

    #[test]
    fn lexer_counts_lambda_chain_above_limit() {
        let src =
            format!("x={}1\n", "lambda:".repeat(SETUP_PY_MAX_NESTING + 1));
        assert!(lexer_recursion_depth(&src) > SETUP_PY_MAX_NESTING);
    }

    #[test]
    fn lexer_counts_attribute_chain_above_limit() {
        let src = format!("x=a{}\n", ".b".repeat(SETUP_PY_MAX_NESTING + 1));
        assert!(lexer_recursion_depth(&src) > SETUP_PY_MAX_NESTING);
    }

    #[test]
    fn lexer_counts_call_chain_above_limit() {
        let src = format!("x=f{}\n", "()".repeat(SETUP_PY_MAX_NESTING + 1));
        assert!(lexer_recursion_depth(&src) > SETUP_PY_MAX_NESTING);
    }

    #[test]
    fn lexer_counts_subscript_chain_above_limit() {
        let src = format!("x=a{}\n", "[0]".repeat(SETUP_PY_MAX_NESTING + 1));
        assert!(lexer_recursion_depth(&src) > SETUP_PY_MAX_NESTING);
    }

    #[test]
    fn lexer_ignores_sibling_lambda_expressions() {
        let mut src = String::from("x=[\n");
        for _ in 0..(SETUP_PY_MAX_NESTING + 1) {
            src.push_str("    lambda: 1,\n");
        }
        src.push_str("]\n");
        assert!(lexer_recursion_depth(&src) <= SETUP_PY_MAX_NESTING);
    }

    #[test]
    fn lexer_ignores_sibling_if_statements() {
        let mut src = String::from("x=1\n");
        for _ in 0..(SETUP_PY_MAX_NESTING + 1) {
            src.push_str("if 1:\n    pass\n");
        }
        assert!(lexer_recursion_depth(&src) <= SETUP_PY_MAX_NESTING);
    }

    #[test]
    fn guarded_parse_rejects_over_limit_prefix() {
        let src = format!("x={}1\n", "-".repeat(SETUP_PY_MAX_NESTING + 1));
        assert!(matches!(
            parse_guarded_module(&src),
            Err(GuardedParseError::OverLimit)
        ));
    }

    #[test]
    fn guarded_parse_accepts_small_module() {
        parse_guarded_module("x=1\n").expect("small module parses");
    }

    #[test]
    fn deep_attribute_drop_uses_grown_stack() {
        // Length that overflowed recursive Drop on an 8 MiB stack.
        let src = format!(
            "x=a{}\n",
            ".b".repeat(crate::parser::setup_py::DEEP_ATTRIBUTE_CHAIN)
        );
        let parsed = parse_module(&src).expect("attribute chain parses");
        let depth = ast_recursion_depth(parsed.syntax());
        assert!(depth > SETUP_PY_MAX_NESTING);
        drop_on_grown_stack(parsed, depth);
    }

    #[test]
    fn ast_depth_backstop_sees_unary_chain() {
        let src = format!("x={}1\n", "-".repeat(SETUP_PY_MAX_NESTING + 1));
        let parsed = parse_module(&src).expect("unary chain parses");
        assert!(ast_recursion_depth(parsed.syntax()) > SETUP_PY_MAX_NESTING);
        drop_on_grown_stack(parsed, SETUP_PY_MAX_NESTING + 2);
        let err = parse_guarded_module(&src).unwrap_err();
        assert!(matches!(err, GuardedParseError::OverLimit));
        let _ = format!("{err:?}");
    }

    #[test]
    fn guarded_parse_returns_parse_error() {
        assert!(matches!(
            parse_guarded_module("def\n"),
            Err(GuardedParseError::Parse(_))
        ));
    }

    #[test]
    fn ast_walk_covers_common_constructs() {
        let src = r#"
from pkg import setup
@decorator
def func[T: int = int](x: int = 1, *args, **kwargs) -> int:
    y = x + 1
    y += 1
    z: int = y
    del z
    if x:
        pass
    elif x == 2:
        return x
    else:
        return 0
    for i in args:
        continue
    else:
        break
    while x:
        pass
    else:
        pass
    with open("f") as handle:
        pass
    match x:
        case {"k": [1, *rest]}:
            pass
        case Point(x=1) as p if p:
            pass
        case 1 | 2:
            pass
        case _:
            pass
    try:
        raise ValueError from None
    except ValueError as err:
        assert err, "msg"
    else:
        pass
    finally:
        pass
    return {x for x in args if x} | {k: v for k, v in kwargs.items()}

@decorator
class Child[T: int = int](Base, metaclass=Meta):
    type Alias[T] = list[T]
    type Pack[*Ts = ()] = tuple[*Ts]
    type Spec[**P = []] = P
    value = (lambda a=1: a)(1 if True else 0)
    expr = f"{value:>{width}}"
    tmpl = t"{value}"
    plain = {1, 2}
    unpacked = {**mapping}
    nums = [n for n in range(3)]
    gen = (n for n in range(3))
    sl = nums[1:2:1]
    sl_open = nums[:]
    sl_lo = nums[1:]
    sl_hi = nums[:2]
    sl_step = nums[::1]
    named = (walrus := 1)
    starred = [*nums]
    compare = 0 < walrus < 10
    boolean = True and False or None
    unary = -~+1
    attr = setuptools.setup
    sub = nums[0]
    ann: int

async def waiter():
    return await coro

def gen():
    yield 1
    yield from xs
    return

def bare_forms():
    with open("f"):
        pass
    try:
        raise
    except:
        pass
    try:
        raise ValueError
    except ValueError:
        pass
    assert True
    match x:
        case {**rest}:
            pass
        case Point(1):
            pass

global g
nonlocal n
"#;
        parse_guarded_module(src).expect("fixture parses");
    }

    #[test]
    fn lexer_keeps_scanning_after_unknown_token() {
        let src = format!(
            "x='\\'\ny={}1{}\n",
            "[".repeat(SETUP_PY_MAX_NESTING + 1),
            "]".repeat(SETUP_PY_MAX_NESTING + 1)
        );
        assert!(lexer_recursion_depth(&src) > SETUP_PY_MAX_NESTING);
    }
}
