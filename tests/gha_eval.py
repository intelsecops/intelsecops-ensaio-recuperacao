"""Avaliador local (subconjunto) das condições de jobs do GitHub Actions, para testar a cadeia de recuperação.

Semântica reproduzida (documentação do GitHub Actions):
- `if:` ausente ⇒ `success()`. Expressão sem função de status ⇒ `success() && (expr)`.
- `success()`: nenhum ancestral (dependência direta ou indireta) terminou em failure/cancelled/skipped... para jobs, o
  GitHub considera bem-sucedido só se TODOS os ancestrais terminaram em success (job pulado propaga o pulo).
- `failure()`: algum ancestral terminou em failure.
- `cancelled()`: a execução foi cancelada. `always()`: sempre verdadeiro.
- Com a execução cancelada, só rodam jobs cuja condição seja verdadeira mesmo cancelada (ex.: always(), cancelled()).
Suporta: !, &&, ||, ==, !=, parênteses, literais 'texto', true/false, needs.X.result, needs.X.outputs.Y, inputs.X.
"""
import re

import yaml

_TOK = re.compile(r"\s*(?:(\|\||&&|==|!=|!|\(|\))|('(?:[^']|'')*')|(true|false)\b|([A-Za-z_][\w.\-]*\(\))|([A-Za-z_][\w.\-]*))")
STATUS = ("success()", "failure()", "cancelled()", "always()")


def _tokens(expr):
    pos, out = 0, []
    expr = expr.strip()
    if expr.startswith("${{") and expr.endswith("}}"):
        expr = expr[3:-2]
    while pos < len(expr):
        m = _TOK.match(expr, pos)
        if not m or m.end() == pos:
            if expr[pos:].strip() == "":
                break
            raise ValueError(f"expressão não suportada: {expr[pos:pos + 30]!r}")
        pos = m.end()
        op, lit, boo, fn, ident = m.groups()
        out.append(("op", op) if op else ("lit", lit[1:-1].replace("''", "'")) if lit is not None
                   else ("lit", boo == "true") if boo else ("fn", fn) if fn else ("id", ident))
    return out


class _Parser:
    def __init__(self, toks, ctx):
        self.t, self.i, self.ctx = toks, 0, ctx

    def peek(self):
        return self.t[self.i] if self.i < len(self.t) else (None, None)

    def take(self):
        tok = self.peek(); self.i += 1; return tok

    def expr(self):
        v = self.and_()
        while self.peek() == ("op", "||"):
            self.take(); r = self.and_(); v = v or r
        return v

    def and_(self):
        v = self.cmp()
        while self.peek() == ("op", "&&"):
            self.take(); r = self.cmp(); v = v and r
        return v

    def cmp(self):
        v = self.unary()
        while self.peek() in (("op", "=="), ("op", "!=")):
            op = self.take()[1]; r = self.unary()
            v = (str(v) == str(r)) if op == "==" else (str(v) != str(r))
        return v

    def unary(self):
        if self.peek() == ("op", "!"):
            self.take(); return not self.unary()
        if self.peek() == ("op", "("):
            self.take(); v = self.expr()
            if self.take() != ("op", ")"):
                raise ValueError("parêntese não fechado")
            return v
        kind, val = self.take()
        if kind == "lit":
            return val
        if kind == "fn":
            return self.ctx["status"][val]
        if kind == "id":
            return self.ctx["resolve"](val)
        raise ValueError(f"token inesperado: {val!r}")


def avaliar(expr, status, resolve):
    p = _Parser(_tokens(expr), {"status": status, "resolve": resolve})
    v = p.expr()
    if p.i != len(p.t):
        raise ValueError("sobra na expressão")
    return bool(v)


def carregar(caminho):
    wf = yaml.safe_load(open(caminho, encoding="utf-8"))
    jobs = {}
    for nome, j in wf["jobs"].items():
        needs = j.get("needs") or []
        jobs[nome] = {"needs": [needs] if isinstance(needs, str) else list(needs), "if": j.get("if")}
    return jobs


def simular(jobs, resultado_se_executar, inputs=None, outputs=None, cancelar_antes_de=(), cancelar_durante=()):
    """Executa a cadeia em ordem topológica. `resultado_se_executar[job]` diz como o job termina se rodar
    (padrão success). `cancelar_antes_de`: a execução é cancelada antes desses jobs começarem (o job em andamento,
    se listado em resultado_se_executar como 'cancelled', termina cancelado). `cancelar_durante`: o job começa
    normalmente e a execução é cancelada enquanto ele roda (termina 'cancelled'). Devolve {job: result}."""
    inputs, outputs = inputs or {}, outputs or {}
    res, cancelada, pend = {}, False, list(jobs)
    anc = {}

    def ancestrais(j):
        if j not in anc:
            s = set()
            for n in jobs[j]["needs"]:
                s |= {n} | ancestrais(n)
            anc[j] = s
        return anc[j]

    while pend:
        for j in pend:
            if all(n in res for n in jobs[j]["needs"]):
                break
        else:
            raise ValueError("ciclo de dependências")
        pend.remove(j)
        if j in cancelar_antes_de:
            cancelada = True
        a = [res[x] for x in ancestrais(j)]
        status = {"success()": not cancelada and all(r == "success" for r in a),
                  "failure()": any(r == "failure" for r in a),
                  "cancelled()": cancelada, "always()": True}

        def resolve(nome):
            partes = nome.split(".")
            if partes[0] == "needs" and len(partes) >= 3:
                if partes[2] == "result":
                    return res.get(partes[1], "")
                if partes[2] == "outputs":
                    return outputs.get(partes[1], {}).get(partes[3], "")
            if partes[0] == "inputs":
                return inputs.get(partes[1], "")
            return ""

        cond = jobs[j]["if"]
        if cond is None:
            roda = status["success()"]
        else:
            tem_status = any(s in str(cond) for s in STATUS)
            roda = avaliar(str(cond), status, resolve)
            if not tem_status:
                roda = roda and status["success()"]
        if cancelada and roda and cond is not None and not any(s in str(cond) for s in ("always()", "cancelled()")):
            roda = False
        if roda and j in cancelar_durante:
            res[j] = "cancelled"
            cancelada = True
            continue
        res[j] = (resultado_se_executar.get(j, "success") if not cancelada else
                  ("cancelled" if resultado_se_executar.get(j) == "cancelled" else resultado_se_executar.get(j, "success"))) if roda else "skipped"
    return res
