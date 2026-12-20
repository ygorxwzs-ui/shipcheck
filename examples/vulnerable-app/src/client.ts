// Fixture propositalmente vulnerável — NÃO usar segredos reais aqui.
export const stripeKey = "sk_live_51EXAMPLEfakefakefake";
export const supabaseServiceRole = "service_role: nunca deveria estar no browser";
export const api = fetch("http://localhost:5432/api");
export const exposedSecret = process.env.NEXT_PUBLIC_API_SECRET;
