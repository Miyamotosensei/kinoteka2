// Учебная реализация аутентификации на LocalStorage.
// ВНИМАНИЕ: НЕ использовать в реальных проектах — пароли доступны в браузере.
// Для продакшена нужен бэкенд с базой данных и правильным хэшированием (bcrypt/argon2).

const USERS_KEY = 'kp_users';
const SESSION_KEY = 'kp_session';

// Хэширование через Web Crypto API (SHA-256) — лучше чем plaintext, но недостаточно для продакшена.
async function hashPassword(password) {
  const encoder = new TextEncoder();
  const data = encoder.encode(password);
  const hash = await crypto.subtle.digest('SHA-256', data);
  return Array.from(new Uint8Array(hash))
    .map(b => b.toString(16).padStart(2, '0'))
    .join('');
}

const readUsers = () => {
  try {
    return JSON.parse(localStorage.getItem(USERS_KEY) || '[]');
  } catch {
    return [];
  }
};
const writeUsers = users => localStorage.setItem(USERS_KEY, JSON.stringify(users));

export const getSession = () => {
  try {
    return JSON.parse(localStorage.getItem(SESSION_KEY) || 'null');
  } catch {
    return null;
  }
};

export async function register({ email, password, name }) {
  email = email.trim().toLowerCase();
  if (!email || !password || !name) throw new Error('Заполните все поля');
  if (password.length < 6) throw new Error('Пароль должен быть не короче 6 символов');
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) throw new Error('Неверный email');

  const users = readUsers();
  if (users.some(u => u.email === email)) {
    throw new Error('Пользователь с таким email уже существует');
  }

  const passwordHash = await hashPassword(password);
  const user = { id: crypto.randomUUID(), email, name, passwordHash, createdAt: Date.now() };
  writeUsers([...users, user]);

  const session = { id: user.id, email: user.email, name: user.name };
  localStorage.setItem(SESSION_KEY, JSON.stringify(session));
  return session;
}

export async function login({ email, password }) {
  email = email.trim().toLowerCase();
  const users = readUsers();
  const user = users.find(u => u.email === email);
  if (!user) throw new Error('Пользователь не найден');

  const passwordHash = await hashPassword(password);
  if (user.passwordHash !== passwordHash) throw new Error('Неверный пароль');

  const session = { id: user.id, email: user.email, name: user.name };
  localStorage.setItem(SESSION_KEY, JSON.stringify(session));
  return session;
}

export function logout() {
  localStorage.removeItem(SESSION_KEY);
}
