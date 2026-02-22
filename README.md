# Gaga AI Access Control

## Локальный запуск
1. Создайте `.env` из шаблона:
   ```bash
   cp .env.example .env
   ```
2. Заполните переменные:
   - `XAI_API_KEY`
   - `XAI_MANAGEMENT_API_KEY` (опционально, для баланса)
   - `XAI_TEAM_ID` (опционально, для баланса)
   - `ADMIN_LOGIN`
   - `ADMIN_PASSWORD`
3. Запустите:
   ```bash
   npm run dev
   ```
   или:
   ```bash
   node server.js
   ```

## Bootstrap админа
- Если в БД нет ADMIN, он создаётся автоматически при старте.
- Используются `ADMIN_LOGIN/ADMIN_PASSWORD`.
- Если `ADMIN_PASSWORD` пустой, пароль генерируется один раз и печатается в консоль.

## Где хранится БД
- Локально: `data/auth-db.json`.
- Это файловая DB (JSON): `users`, `sessions`, `usage`.
- На Vercel автоматически используется `/tmp/auth-db.json` (временное хранилище).

## Доступные лимиты
Для GUEST (в `/admin`):
- `daily_limit` — успешных генераций в сутки.
- `session_limit` — успешных генераций в рамках сессии.
- `image_limit_daily` — успешных image-генераций в сутки.
- `video_limit_daily` — успешных video-генераций в сутки.
- `session_limit_override` — лимит конкретной онлайн-сессии.

## Online sessions + heartbeat
- Клиент шлёт heartbeat на `/api/session/heartbeat` каждые ~12 секунд.
- Сессия `online`, если heartbeat был за последние 30 секунд.
- В `/admin` видно: login, role, IP, UA, генерации по сессии/за день.
- Админ может завершать сессии, блокировать пользователя, сбрасывать сессии.

## Подготовка к GitHub
Проект уже подготовлен:
- добавлен `package.json`
- добавлен `.gitignore` (не коммитит `.env`, локальную БД и служебные файлы)
- добавлен `vercel.json`
- добавлен `api/index.js` для Vercel Serverless

Команды:
```bash
git init
git add .
git commit -m "Prepare Gaga AI for Vercel deploy"
git branch -M main
git remote add origin <YOUR_GITHUB_REPO_URL>
git push -u origin main
```

## Деплой на Vercel (бесплатный)
1. Импортируйте репозиторий в Vercel.
2. Framework preset: `Other`.
3. Build command: пусто.
4. Output directory: пусто.
5. В `Environment Variables` добавьте:
   - `XAI_API_KEY`
   - `XAI_MANAGEMENT_API_KEY`
   - `XAI_TEAM_ID`
   - `ADMIN_LOGIN`
   - `ADMIN_PASSWORD`
6. Deploy.

## Важные ограничения Vercel Free
- Файловая БД на Vercel временная (`/tmp`) и не гарантирует долгую сохранность.
- Долгие запросы (особенно генерация видео с ожиданием результата) могут упираться в лимит времени serverless function.

Для продакшена:
- вынесите БД во внешний сервис (Neon/Supabase/Postgres),
- вынесите долгие видео-задачи в очередь/воркер (или хостинг с постоянным процессом).
