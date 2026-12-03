FROM node:20-alpine

WORKDIR /app

# Копируем зависимости и ставим их
COPY package*.json ./
RUN npm install --production

# Копируем сервер и собранный фронтенд (dist)
COPY server.js ./
COPY dist ./dist

# Если есть начальная база db.json, копируем и её
COPY db.json* ./

EXPOSE 8000

CMD ["node", "server.js"]
