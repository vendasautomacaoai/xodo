// Xodó — pagamento Pix automático via Mercado Pago + liberação do código.
// Segredo esperado (Edge Functions > Secrets no Supabase, projeto
// yhhupiakvrqldxqbjmca): MERCADOPAGO_ACCESS_TOKEN (produção, mesmo da Postaí).
// SUPABASE_URL e SUPABASE_SERVICE_ROLE_KEY são injetados automaticamente;
// a service role NUNCA vai para o navegador.
//
// Fluxo: cliente escolhe o plano e paga o Pix do Mercado Pago -> o MP avisa
// no webhook -> conferimos o pagamento direto na API do MP (nunca confiamos
// no corpo do webhook) -> geramos o código do plano em xodo_codigos e o
// cliente vê o código na tela (polling de status com token).
// No painel, esta função é criada com Verify JWT DESLIGADO: criar/status são
// públicos (com rate limit e validação) e o webhook do MP não manda JWT.

const ORIGENS_PERMITIDAS = [
  "https://xodo-synapse.vercel.app",
  "http://localhost:8000",
  "http://127.0.0.1:8000",
];
function corsHeaders(req: Request) {
  const origem = req.headers.get("origin") || "";
  return {
    "Access-Control-Allow-Origin": ORIGENS_PERMITIDAS.includes(origem)
      ? origem
      : ORIGENS_PERMITIDAS[0],
    "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Vary": "Origin",
  };
}
function json(req: Request, body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(req), "Content-Type": "application/json" },
  });
}
function ipCliente(req: Request) {
  const partes = (req.headers.get("x-forwarded-for") || "").split(",");
  return partes[partes.length - 1]?.trim() || "desconhecido";
}
function corpoGrande(req: Request) {
  const len = Number(req.headers.get("content-length"));
  return Number.isFinite(len) && len > 16384;
}
async function lerJson(req: Request) {
  const textoCorpo = await req.text().catch(() => "");
  if (textoCorpo.length > 16384) return { grande: true as const };
  try {
    return { body: JSON.parse(textoCorpo) as Record<string, any> };
  } catch {
    return { invalido: true as const };
  }
}

// Rate limit em memória (por instância): teto apertado, metade do limite.
// Não há RPC de rate limit neste projeto; se um dia houver, trocar aqui.
const hitsMemoria = new Map<string, number[]>();
function rateCheck(chave: string, limite: number, janelaSeg: number): boolean {
  const agora = Date.now();
  const corte = agora - janelaSeg * 1000;
  const lista = (hitsMemoria.get(chave) ?? []).filter((t) => t > corte);
  lista.push(agora);
  hitsMemoria.set(chave, lista);
  if (hitsMemoria.size > 5000) {
    for (const [k, v] of hitsMemoria) {
      if (!v.length || v[v.length - 1] <= corte) hitsMemoria.delete(k);
    }
  }
  return lista.length <= Math.max(1, Math.floor(limite / 2));
}

const NOTIFICATION_URL =
  "https://yhhupiakvrqldxqbjmca.supabase.co/functions/v1/xodo-pagamento/webhook";

// Planos e preços SÓ no servidor: o navegador manda a chave do plano,
// nunca o valor. Prefixo do código gerado por plano.
const PLANOS: Record<string, { valor: number; prefixo: string; rotulo: string }> = {
  "100": { valor: 19.97, prefixo: "XOD1", rotulo: "Até 100 leads" },
  "1000": { valor: 99.97, prefixo: "XOD2", rotulo: "Até 1.000 leads" },
  "ilimitado": { valor: 499.97, prefixo: "XOD3", rotulo: "Leads ilimitados" },
};

const texto = (v: unknown, max = 120) => String(v ?? "").trim().slice(0, max);
const centavos = (v: number) => Math.round(v * 100);

async function sha256Hex(textoPuro: string) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(textoPuro));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
}
function gerarTokenAcesso() {
  const bytes = crypto.getRandomValues(new Uint8Array(32));
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
// Código no formato que a página já aceita: XOD1-XXXXXX (6 caracteres,
// sem 0/O/1/I para não confundir na digitação).
function gerarCodigo(prefixo: string) {
  const alfabeto = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
  const bytes = crypto.getRandomValues(new Uint8Array(6));
  const sufixo = [...bytes].map((b) => alfabeto[b % alfabeto.length]).join("");
  return `${prefixo}-${sufixo}`;
}

// ---------- Supabase (PostgREST com service role, só no servidor) ----------
function sbConfig() {
  const url = Deno.env.get("SUPABASE_URL");
  const key = Deno.env.get("SUPABASE_SERVICE_ROLE_KEY");
  return url && key ? { url, key } : null;
}
async function sb(path: string, method: string, body?: unknown) {
  const cfg = sbConfig();
  if (!cfg) return { ok: false, status: 503, data: null as any };
  const resp = await fetch(`${cfg.url}/rest/v1/${path}`, {
    method,
    headers: {
      apikey: cfg.key,
      Authorization: `Bearer ${cfg.key}`,
      "Content-Type": "application/json",
      Prefer: "return=representation",
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await resp.json().catch(() => null);
  return { ok: resp.ok, status: resp.status, data };
}

// ---------- Mercado Pago ----------
async function mercadoPago(path: string, method: string, payload?: unknown, idempotencyKey?: string) {
  const token = Deno.env.get("MERCADOPAGO_ACCESS_TOKEN");
  if (!token) return { ok: false, status: 503, data: null as any };
  const headers: Record<string, string> = {
    Authorization: `Bearer ${token}`,
    Accept: "application/json",
    "Content-Type": "application/json",
  };
  if (idempotencyKey) headers["X-Idempotency-Key"] = idempotencyKey;
  const resp = await fetch(`https://api.mercadopago.com${path}`, {
    method,
    headers,
    body: payload === undefined ? undefined : JSON.stringify(payload),
  });
  const data = await resp.json().catch(() => null);
  return { ok: resp.ok, status: resp.status, data };
}

// ---------- Liberação após pagamento aprovado ----------
// Idempotente: a trava de status (aguardando_pagamento -> pago) garante que
// webhook repetido, ou webhook + polling ao mesmo tempo, geram UM código só.
async function liberarCodigo(pedido: any, paymentId: string): Promise<string | null> {
  if (pedido.codigo_gerado) return String(pedido.codigo_gerado);
  const trava = await sb(
    `xodo_pedidos?id=eq.${pedido.id}&status=eq.aguardando_pagamento`,
    "PATCH",
    { status: "pago", mp_payment_id: paymentId, pago_em: new Date().toISOString() },
  );
  const travado = Array.isArray(trava.data) && trava.data.length > 0;
  if (!travado) {
    // Outro caminho já liberou: devolve o código já gravado, sem gerar outro.
    const busca = await sb(`xodo_pedidos?id=eq.${pedido.id}&select=codigo_gerado`, "GET");
    const atual = Array.isArray(busca.data) ? busca.data[0] : null;
    return atual?.codigo_gerado ? String(atual.codigo_gerado) : null;
  }
  const plano = PLANOS[String(pedido.plano)];
  if (!plano) return null;
  // Gera e insere em xodo_codigos; colisão de código (raro) tenta de novo.
  for (let tentativa = 0; tentativa < 5; tentativa++) {
    const codigo = gerarCodigo(plano.prefixo);
    const inserido = await sb("xodo_codigos", "POST", {
      codigo,
      nome: String(pedido.email || ""),
      ativo: true,
    });
    if (inserido.ok) {
      await sb(`xodo_pedidos?id=eq.${pedido.id}`, "PATCH", { codigo_gerado: codigo })
        .catch(() => null);
      return codigo;
    }
    console.error("xodo_codigos insert falhou", inserido.status,
      JSON.stringify(inserido.data).slice(0, 200));
  }
  // Pagou mas não gerou: fica status pago sem código para o dono resolver
  // no ADM; o cliente é orientado a chamar no WhatsApp.
  return null;
}

// Confere um pagamento na API do MP e libera se aprovado e valor bater.
async function conferirPagamento(paymentId: string): Promise<void> {
  if (!/^\d+$/.test(paymentId)) return;
  const pagamento = await mercadoPago(`/v1/payments/${paymentId}`, "GET");
  if (!pagamento.ok || !pagamento.data) return;
  const pg = pagamento.data;
  if (pg.status !== "approved") return;
  const pedidoId = texto(pg.external_reference, 60);
  if (!/^[0-9a-f-]{36}$/i.test(pedidoId)) return;
  const busca = await sb(`xodo_pedidos?id=eq.${pedidoId}&select=*`, "GET");
  const pedido = Array.isArray(busca.data) ? busca.data[0] : null;
  if (!pedido) return;
  if (centavos(Number(pg.transaction_amount)) !== centavos(Number(pedido.valor))) {
    console.error("xodo valor pago difere do pedido", pedido.id);
    return;
  }
  await liberarCodigo(pedido, paymentId);
}

// ---------- Webhook do Mercado Pago ----------
async function tratarWebhook(req: Request) {
  let paymentId = "";
  try {
    const url = new URL(req.url);
    paymentId = texto(url.searchParams.get("data.id") || url.searchParams.get("id"), 40);
    if (!paymentId && req.method === "POST") {
      const lido = await lerJson(req);
      const corpo = "body" in lido ? lido.body : null;
      paymentId = texto(corpo?.data?.id ?? corpo?.id, 40);
    }
  } catch {
    paymentId = "";
  }
  // 200 mesmo sem id: notificação estranha não gera retentativa infinita.
  if (/^\d+$/.test(paymentId)) await conferirPagamento(paymentId);
  return json(req, { ok: true });
}

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: corsHeaders(req) });

  const url = new URL(req.url);
  const ip = ipCliente(req);
  if (corpoGrande(req)) return json(req, { erro: "Dados inválidos." }, 413);

  if (url.pathname.endsWith("/webhook")) {
    if (!rateCheck(`webhook:${ip}`, 240, 60)) return json(req, { ok: true });
    return tratarWebhook(req);
  }
  if (req.method !== "POST") return json(req, { erro: "Método não permitido." }, 405);

  const lido = await lerJson(req);
  if ("grande" in lido) return json(req, { erro: "Dados inválidos." }, 413);
  if ("invalido" in lido) return json(req, { erro: "Dados inválidos." }, 400);
  const body: Record<string, any> = lido.body;
  const acao = texto(body.acao, 20);
  if (acao === "webhook") return tratarWebhook(req);

  // ---------- status: polling do cliente, código só com token e pago ----------
  if (acao === "status") {
    if (!rateCheck(`status:${ip}`, 120, 60)) {
      return json(req, { erro: "Muitas consultas seguidas. Aguarde um pouco." }, 429);
    }
    const pedidoId = texto(body.pedido_id, 60);
    const tokenAcesso = texto(body.token_acesso, 128);
    if (!/^[0-9a-f-]{36}$/i.test(pedidoId) || !tokenAcesso) {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    const busca = await sb(
      `xodo_pedidos?id=eq.${pedidoId}&select=id,plano,valor,status,mp_payment_id,codigo_gerado,token_hash`,
      "GET",
    );
    let pedido = Array.isArray(busca.data) ? busca.data[0] : null;
    if (!pedido || !pedido.token_hash ||
        (await sha256Hex(tokenAcesso)) !== String(pedido.token_hash)) {
      return json(req, { erro: "Pedido não encontrado." }, 404);
    }
    // Se o webhook atrasar, o próprio polling confere no MP e libera.
    if (pedido.status === "aguardando_pagamento" && pedido.mp_payment_id) {
      await conferirPagamento(String(pedido.mp_payment_id));
      const denovo = await sb(
        `xodo_pedidos?id=eq.${pedidoId}&select=id,plano,valor,status,mp_payment_id,codigo_gerado,token_hash`,
        "GET",
      );
      pedido = (Array.isArray(denovo.data) ? denovo.data[0] : null) ?? pedido;
    }
    const pago = pedido.status === "pago";
    return json(req, {
      status: pedido.status,
      plano: pedido.plano,
      valor: Number(pedido.valor),
      // Código de acesso só depois do pagamento confirmado.
      codigo: pago ? (pedido.codigo_gerado || null) : null,
    });
  }

  // ---------- criar: pedido + Pix do Mercado Pago ----------
  if (acao === "criar") {
    if (!rateCheck(`criar:${ip}`, 20, 60)) {
      return json(req, { erro: "Muitas tentativas seguidas. Aguarde um minuto." }, 429);
    }
    if (!Deno.env.get("MERCADOPAGO_ACCESS_TOKEN") || !sbConfig()) {
      return json(req,
        { erro: "Pagamento automático ainda não configurado. Use o Pix manual abaixo.", configurado: false },
        503,
      );
    }
    const planoChave = texto(body.plano, 20);
    const plano = PLANOS[planoChave];
    if (!plano) return json(req, { erro: "Plano inválido. Escolha um plano e tente de novo." }, 400);
    const email = texto(body.email, 120).toLowerCase();
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(email)) {
      return json(req, { erro: "Informe um e-mail válido para o pagamento Pix." }, 400);
    }
    const chaveEmail = `criar-email:${await sha256Hex(email)}`;
    if (!rateCheck(chaveEmail, 10, 3600)) {
      return json(req, { erro: "Muitas tentativas com este e-mail. Aguarde um pouco e tente de novo." }, 429);
    }

    const tokenAcesso = gerarTokenAcesso();
    const inserido = await sb("xodo_pedidos", "POST", {
      plano: planoChave,
      valor: plano.valor,
      email,
      status: "aguardando_pagamento",
      token_hash: await sha256Hex(tokenAcesso),
    });
    const pedido = Array.isArray(inserido.data) ? inserido.data[0] : null;
    if (!inserido.ok || !pedido?.id) {
      return json(req, { erro: "Não foi possível criar o pedido agora. Tente de novo em instantes." }, 502);
    }

    const expira = new Date(Date.now() + 30 * 60_000);
    const expiraIso = expira.toISOString().replace("Z", "+00:00");
    const pagamento = await mercadoPago(
      "/v1/payments",
      "POST",
      {
        transaction_amount: plano.valor,
        description: `Xodo - plano ${plano.rotulo}`,
        payment_method_id: "pix",
        payer: { email },
        external_reference: pedido.id,
        notification_url: NOTIFICATION_URL,
        date_of_expiration: expiraIso,
      },
      pedido.id,
    );
    const transacao = pagamento.data?.point_of_interaction?.transaction_data;
    if (!pagamento.ok || !transacao?.qr_code) {
      await sb(`xodo_pedidos?id=eq.${pedido.id}`, "PATCH", { status: "erro_pagamento" })
        .catch(() => null);
      return json(req, { erro: "Não foi possível gerar o Pix agora. Tente de novo ou use o Pix manual abaixo." }, 502);
    }
    await sb(`xodo_pedidos?id=eq.${pedido.id}`, "PATCH", {
      mp_payment_id: String(pagamento.data.id),
    }).catch(() => null);

    return json(req, {
      pedido_id: pedido.id,
      token_acesso: tokenAcesso,
      plano: planoChave,
      valor: plano.valor,
      pix_copia_e_cola: transacao.qr_code,
      qr_code_base64: transacao.qr_code_base64 || null,
      expira_em: pagamento.data.date_of_expiration || expiraIso,
      status: "aguardando_pagamento",
    });
  }

  return json(req, { erro: "Ação inválida." }, 400);
});

// Deploy 2026-12-26: Pix automatico Mercado Pago.
