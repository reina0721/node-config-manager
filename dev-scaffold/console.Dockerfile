FROM node:22-alpine

WORKDIR /workspace/console
ENV NUXT_TELEMETRY_DISABLED=1
RUN corepack enable && corepack prepare pnpm@12.26.0 --activate

COPY package.json pnpm-lock.yaml* ./
RUN if [ -f pnpm-lock.yaml ]; then pnpm install --frozen-lockfile --ignore-scripts; else pnpm install --ignore-scripts; fi

COPY . .

CMD ["pnpm", "run", "dev"]
