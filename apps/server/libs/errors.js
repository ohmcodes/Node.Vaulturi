export class HttpError extends Error {
  constructor(status, code, message, extra) {
    super(message || code);
    this.status = status;
    this.code = code;
    this.extra = extra;
  }
}

export const badRequest = (code = 'bad_request', msg) => new HttpError(400, code, msg);
export const unauthorized = (code = 'unauthorized', msg) => new HttpError(401, code, msg);
export const forbidden = (code = 'forbidden', msg, extra) => new HttpError(403, code, msg, extra);
export const notFound = (code = 'not_found', msg) => new HttpError(404, code, msg);
export const conflict = (code = 'conflict', msg, extra) => new HttpError(409, code, msg, extra);
export const locked = (msg, extra) => new HttpError(423, 'locked', msg, extra);
