// Adaptor Workers: meneruskan /api/* ke handler yang sama dengan versi Pages.
// File statis (public/) dilayani otomatis oleh Workers Static Assets.
import { onRequest } from '../functions/api/[[path]].js';

export default {
  fetch(request, env) {
    const path = new URL(request.url).pathname.replace(/^\/api\/?/, '').split('/').filter(Boolean);
    return onRequest({ request, env, params: { path } });
  },
};
