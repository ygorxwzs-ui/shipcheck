// Fixture: webhook que confia no POST sem verificar assinatura.
export async function POST(req: Request) {
  const body = await req.json();
  if (body.type === "checkout.session.completed") {
    await grantPremium(body.customer);
  }
  return Response.json({ ok: true });
}
declare function grantPremium(customer: string): Promise<void>;
declare const db: { query(q: string): unknown };
