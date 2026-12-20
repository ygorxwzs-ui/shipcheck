// Fixture: query montada por concatenação (sinal sql-concat).
export function byName(name: string) {
  return db.query(`SELECT * FROM pacientes WHERE nome = '${name}'`);
}
