// Netlify Function：飞书免登身份核验
// 密钥只从服务端环境变量读取，禁止写入前端或代码库
// 环境变量：FEISHU_APP_ID, FEISHU_APP_SECRET, ALLOWED_OPEN_IDS（可选，逗号分隔）

var APP_ID = process.env.FEISHU_APP_ID || '';
var APP_SECRET = process.env.FEISHU_APP_SECRET || '';
var ALLOWED_RAW = process.env.ALLOWED_OPEN_IDS || '';

function postJson(url, body, token) {
  var headers = { 'Content-Type': 'application/json; charset=utf-8' };
  if (token) headers.Authorization = 'Bearer ' + token;
  return fetch(url, {
    method: 'POST',
    headers: headers,
    body: JSON.stringify(body)
  }).then(function (r) {
    return r.json().then(function (data) {
      return { status: r.status, data: data };
    });
  });
}

function getJson(url, token) {
  return fetch(url, {
    method: 'GET',
    headers: { Authorization: 'Bearer ' + token }
  }).then(function (r) {
    return r.json().then(function (data) {
      return { status: r.status, data: data };
    });
  });
}

function respond(status, payload) {
  return {
    statusCode: status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store'
    },
    body: JSON.stringify(payload)
  };
}

exports.handler = async function (event) {
  if (!APP_ID || !APP_SECRET) {
    return respond(500, {
      ok: false,
      step: 'env',
      error: '服务端未配置 FEISHU_APP_ID / FEISHU_APP_SECRET 环境变量'
    });
  }

  var method = (event.httpMethod || 'GET').toUpperCase();
  var code = '';
  if (method === 'GET') {
    code = (event.queryStringParameters && event.queryStringParameters.code) || '';
  } else if (method === 'POST') {
    try {
      var parsed = event.body ? JSON.parse(event.body) : {};
      code = parsed.code || '';
    } catch (e) {
      code = '';
    }
  } else {
    return respond(405, { ok: false, error: '仅支持 GET / POST' });
  }

  code = String(code || '').trim();
  if (!code) {
    return respond(400, { ok: false, step: 'code', error: '缺少授权码 code' });
  }

  try {
    // 1. 获取 app_access_token
    var appRes = await postJson('https://open.feishu.cn/open-apis/auth/v3/app_access_token/internal', {
      app_id: APP_ID,
      app_secret: APP_SECRET
    });
    if (!appRes.data || appRes.data.code !== 0 || !appRes.data.app_access_token) {
      return respond(502, {
        ok: false,
        step: 'app_access_token',
        error: '获取应用凭证失败',
        feishu_code: appRes.data && appRes.data.code,
        feishu_msg: appRes.data && appRes.data.msg
      });
    }
    var appToken = appRes.data.app_access_token;

    // 2. 用 code 换取 user_access_token 与 open_id
    var tokenRes = await postJson('https://open.feishu.cn/open-apis/authen/v1/access_token', {
      grant_type: 'authorization_code',
      code: code
    }, appToken);
    var tokenData = tokenRes.data && tokenRes.data.data ? tokenRes.data.data : {};
    if (!tokenRes.data || tokenRes.data.code !== 0 || !tokenData.access_token) {
      return respond(502, {
        ok: false,
        step: 'user_access_token',
        error: '换取用户凭证失败',
        feishu_code: tokenRes.data && tokenRes.data.code,
        feishu_msg: tokenRes.data && tokenRes.data.msg
      });
    }
    var userToken = tokenData.access_token;

    // 3. 获取用户身份信息
    var infoRes = await getJson('https://open.feishu.cn/open-apis/authen/v1/user_info', userToken);
    var info = infoRes.data && infoRes.data.data ? infoRes.data.data : {};
    if (!infoRes.data || infoRes.data.code !== 0) {
      return respond(502, {
        ok: false,
        step: 'user_info',
        error: '获取用户信息失败',
        feishu_code: infoRes.data && infoRes.data.code,
        feishu_msg: infoRes.data && infoRes.data.msg
      });
    }

    var openId = info.open_id || tokenData.open_id || '';
    var allowed = ALLOWED_RAW.split(',').map(function (s) { return s.trim(); }).filter(Boolean);
    var inWhitelist = allowed.length === 0 ? null : allowed.indexOf(openId) !== -1;

    // 只返回身份信息，不把 user_access_token 暴露给前端
    return respond(200, {
      ok: true,
      open_id: openId,
      user_id: info.user_id || tokenData.user_id || '',
      name: info.name || '',
      avatar: info.avatar && info.avatar.avatar_72 || '',
      whitelist_configured: allowed.length > 0,
      in_whitelist: inWhitelist
    });
  } catch (err) {
    return respond(500, { ok: false, step: 'exception', error: String(err && err.message || err) });
  }
};
