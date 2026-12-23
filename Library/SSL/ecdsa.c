/*
 * ecdsa.c - ECDSA verification (FIPS 186-4) for P-256 and P-384.
 *
 * Points are kept in Jacobian coordinates with every field element in
 * Montgomery form (bn.c). The curve has a = -3. Verification computes
 * u1*G + u2*Q with Shamir's trick.
 */
#include "tlsport.h"
#include "bn.h"
#include "ecdsa.h"
#include "ec_curves.h"

typedef struct {
    uint16_t size;                  /* bytes per field element: 32 or 48 */
    const uint8_t *p, *n, *b, *gx, *gy;
} Curve;

/* The pointers are filled in by code, not by an initialiser: GEOS does not
 * relocate pointers stored in initialised data, so a table of them is wrong. */
static void CurveGet(Curve *cv, uint8_t curve)
{
    if (curve == EC_P256) {
        cv->size = 32;
        cv->p = P256_p; cv->n = P256_n; cv->b = P256_b; cv->gx = P256_gx; cv->gy = P256_gy;
    } else {
        cv->size = 48;
        cv->p = P384_p; cv->n = P384_n; cv->b = P384_b; cv->gx = P384_gx; cv->gy = P384_gy;
    }
}

typedef struct { Limb *x, *y, *z; } Pt;

typedef struct {
    Mont mp;
    uint16_t n;                     /* limbs per element */
    Limb *w;                        /* workspace */
    Limb *one;                      /* 1 in Montgomery form */
    Limb *t[14];                    /* temporaries */
} Ctx;

#ifdef SSL_TRACE
void SslTraceNum(const char *what, long v);
#define ETRACE(n) SslTraceNum("ecdsa step", n)
#else
#define ETRACE(n)
#endif
#define NSLOT 48

static void FAdd(Ctx *c, Limb *r, const Limb *a, const Limb *b) { MontAddMod(&c->mp, r, a, b); }
static void FSub(Ctx *c, Limb *r, const Limb *a, const Limb *b) { MontSubMod(&c->mp, r, a, b); }
static void FMul(Ctx *c, Limb *r, const Limb *a, const Limb *b) { MontMul(&c->mp, r, a, b); }

static int IsInf(const Ctx *c, const Pt *p) { return BnIsZero(p->z, c->n); }

static void Copy(const Ctx *c, Pt *r, const Pt *p)
{
    memcpy(r->x, p->x, (size_t)c->n * sizeof(Limb));
    memcpy(r->y, p->y, (size_t)c->n * sizeof(Limb));
    memcpy(r->z, p->z, (size_t)c->n * sizeof(Limb));
}

static void Dbl(Ctx *c, Pt *r, const Pt *p)
{
    Limb **t = c->t;
    /* t0=delta t1=gamma t2=beta t3=alpha t4,t5,t6 = scratch, t7..t9 = X3,Y3,Z3 */
    if (IsInf(c, p)) { Copy(c, r, p); return; }
    FMul(c, t[0], p->z, p->z);                  /* delta = Z1^2 */
    FMul(c, t[1], p->y, p->y);                  /* gamma = Y1^2 */
    FMul(c, t[2], p->x, t[1]);                  /* beta = X1*gamma */
    FSub(c, t[4], p->x, t[0]);
    FAdd(c, t[5], p->x, t[0]);
    FMul(c, t[4], t[4], t[5]);
    FAdd(c, t[3], t[4], t[4]);
    FAdd(c, t[3], t[3], t[4]);                  /* alpha = 3(X1-delta)(X1+delta) */
    FMul(c, t[5], t[3], t[3]);                  /* alpha^2 */
    FAdd(c, t[4], t[2], t[2]);
    FAdd(c, t[4], t[4], t[4]);                  /* 4beta */
    FAdd(c, t[6], t[4], t[4]);                  /* 8beta */
    FSub(c, t[7], t[5], t[6]);                  /* X3 = alpha^2 - 8beta */
    FAdd(c, t[5], p->y, p->z);
    FMul(c, t[5], t[5], t[5]);
    FSub(c, t[5], t[5], t[1]);
    FSub(c, t[9], t[5], t[0]);                  /* Z3 = (Y1+Z1)^2 - gamma - delta */
    FSub(c, t[4], t[4], t[7]);                  /* 4beta - X3 */
    FMul(c, t[4], t[3], t[4]);
    FMul(c, t[5], t[1], t[1]);                  /* gamma^2 */
    FAdd(c, t[5], t[5], t[5]);
    FAdd(c, t[5], t[5], t[5]);
    FAdd(c, t[5], t[5], t[5]);                  /* 8 gamma^2 */
    FSub(c, t[8], t[4], t[5]);                  /* Y3 */
    memcpy(r->x, t[7], (size_t)c->n * sizeof(Limb));
    memcpy(r->y, t[8], (size_t)c->n * sizeof(Limb));
    memcpy(r->z, t[9], (size_t)c->n * sizeof(Limb));
}

static void Add(Ctx *c, Pt *r, const Pt *p, const Pt *q)
{
    Limb **t = c->t;
    /* t0=Z1Z1 t1=Z2Z2 t2=U1 t3=U2 t4=S1 t5=S2 t6=H t7=rr t8=I t9=J t10=V */
    if (IsInf(c, p)) { Copy(c, r, q); return; }
    if (IsInf(c, q)) { Copy(c, r, p); return; }
    FMul(c, t[0], p->z, p->z);
    FMul(c, t[1], q->z, q->z);
    FMul(c, t[2], p->x, t[1]);
    FMul(c, t[3], q->x, t[0]);
    FMul(c, t[4], p->y, q->z); FMul(c, t[4], t[4], t[1]);
    FMul(c, t[5], q->y, p->z); FMul(c, t[5], t[5], t[0]);
    FSub(c, t[6], t[3], t[2]);                  /* H */
    FSub(c, t[7], t[5], t[4]);                  /* S2 - S1 */
    if (BnIsZero(t[6], c->n)) {
        if (BnIsZero(t[7], c->n)) { Dbl(c, r, p); return; }
        memset(r->z, 0, (size_t)c->n * sizeof(Limb));   /* P + (-P) = infinity */
        return;
    }
    FAdd(c, t[8], t[6], t[6]);
    FMul(c, t[8], t[8], t[8]);                  /* I = (2H)^2 */
    FMul(c, t[9], t[6], t[8]);                  /* J = H*I */
    FAdd(c, t[7], t[7], t[7]);                  /* r = 2(S2-S1) */
    FMul(c, t[10], t[2], t[8]);                 /* V = U1*I */
    FMul(c, t[11], t[7], t[7]);
    FSub(c, t[11], t[11], t[9]);
    FSub(c, t[11], t[11], t[10]);
    FSub(c, t[11], t[11], t[10]);               /* X3 = r^2 - J - 2V */
    FSub(c, t[12], t[10], t[11]);
    FMul(c, t[12], t[7], t[12]);                /* r(V - X3) */
    FMul(c, t[4], t[4], t[9]);
    FAdd(c, t[4], t[4], t[4]);                  /* 2 S1 J */
    FSub(c, t[12], t[12], t[4]);                /* Y3 */
    FAdd(c, t[13], p->z, q->z);
    FMul(c, t[13], t[13], t[13]);
    FSub(c, t[13], t[13], t[0]);
    FSub(c, t[13], t[13], t[1]);
    FMul(c, t[13], t[13], t[6]);                /* Z3 */
    memcpy(r->x, t[11], (size_t)c->n * sizeof(Limb));
    memcpy(r->y, t[12], (size_t)c->n * sizeof(Limb));
    memcpy(r->z, t[13], (size_t)c->n * sizeof(Limb));
}

static int Bit(const Limb *a, uint16_t i) { return (int)((a[i >> 5] >> (i & 31)) & 1); }

/* DER INTEGER at *p: sets value pointer/length (leading zeros stripped) */
static int DerInt(const uint8_t **p, const uint8_t *end, const uint8_t **v, uint16_t *vl)
{
    uint16_t len;
    if (*p + 2 > end || (*p)[0] != 0x02) return 0;
    len = (*p)[1];
    if (len & 0x80) return 0;                   /* lengths here are < 128 */
    if (*p + 2 + len > end || len == 0) return 0;
    *v = *p + 2;
    *vl = len;
    *p += 2 + len;
    while (*vl > 1 && (*v)[0] == 0) { (*v)++; (*vl)--; }
    return 1;
}

int EcdsaVerifyDer(uint8_t curve, const uint8_t *pub, uint16_t pubLen,
                   const uint8_t *hash, uint16_t hashLen,
                   const uint8_t *sigDer, uint16_t sigLen)
{
    Curve curveBuf;
    const Curve *cv = &curveBuf;
    Ctx c;
    Mont mn;
    Pt G, Q, T, R;
    Limb *slot[NSLOT], *bm, *e, *rr, *ss, *u1, *u2, *winv, *sm, *tmp;
    const uint8_t *rp, *sp, *q = sigDer, *end;
    uint16_t rl, sl, n, i, bits, hl;
    uint8_t *expb = NULL;
    int ok = 0, nSetup = 0, pSetup = 0;
    uint32_t total;

    if (curve != EC_P256 && curve != EC_P384) return 0;
    CurveGet(&curveBuf, curve);
    if (pubLen != 1 + 2 * cv->size || pub[0] != 4) return 0;
    /* SEQUENCE { INTEGER r, INTEGER s } */
    if (sigLen < 8 || sigDer[0] != 0x30) return 0;
    if (sigDer[1] & 0x80) {
        if (sigDer[1] != 0x81 || sigLen < 3) return 0;
        q = sigDer + 3; end = sigDer + 3 + sigDer[2];
        if (end != sigDer + sigLen) return 0;
    } else {
        q = sigDer + 2; end = sigDer + 2 + sigDer[1];
        if (end != sigDer + sigLen) return 0;
    }
    ETRACE(1);
    if (!DerInt(&q, end, &rp, &rl) || !DerInt(&q, end, &sp, &sl) || q != end) return 0;
    if (rl > cv->size || sl > cv->size) return 0;

    ETRACE(2);
    memset(&c, 0, sizeof(c));
    if (!MontSetup(&c.mp, cv->p, cv->size)) return 0;
    pSetup = 1;
    if (!MontSetup(&mn, cv->n, cv->size)) goto done;
    nSetup = 1;
    ETRACE(3);
    n = c.n = c.mp.n;
    total = (uint32_t)NSLOT * n * sizeof(Limb);
    c.w = (Limb *)TlsAlloc(total);
    expb = (uint8_t *)TlsAlloc(cv->size);
    ETRACE(4);
    if (c.w == NULL || expb == NULL) goto done;
    memset(c.w, 0, (size_t)total);
    for (i = 0; i < NSLOT; i++) slot[i] = c.w + (uint32_t)i * n;
    G.x = slot[0]; G.y = slot[1]; G.z = slot[2];
    Q.x = slot[3]; Q.y = slot[4]; Q.z = slot[5];
    T.x = slot[6]; T.y = slot[7]; T.z = slot[8];
    R.x = slot[9]; R.y = slot[10]; R.z = slot[11];
    c.one = slot[12]; bm = slot[13];
    for (i = 0; i < 14; i++) c.t[i] = slot[14 + i];
    e = slot[28]; rr = slot[29]; ss = slot[30]; u1 = slot[31]; u2 = slot[32];
    winv = slot[33]; sm = slot[34]; tmp = slot[35];

    /* 1 and b in Montgomery form */
    tmp[0] = 1;
    MontMul(&c.mp, c.one, tmp, c.mp.rr);
    BnFromBytes(tmp, n, cv->b, cv->size);
    MontMul(&c.mp, bm, tmp, c.mp.rr);

    /* public key Q: coordinates < p and on the curve */
    BnFromBytes(tmp, n, pub + 1, cv->size);
    if (BnCmp(tmp, c.mp.m, n) >= 0) goto done;
    MontMul(&c.mp, Q.x, tmp, c.mp.rr);
    BnFromBytes(tmp, n, pub + 1 + cv->size, cv->size);
    if (BnCmp(tmp, c.mp.m, n) >= 0) goto done;
    MontMul(&c.mp, Q.y, tmp, c.mp.rr);
    memcpy(Q.z, c.one, (size_t)n * sizeof(Limb));
    {   /* y^2 == x^3 - 3x + b */
        Limb *l = c.t[0], *r2 = c.t[1], *x3 = c.t[2];
        FMul(&c, l, Q.y, Q.y);
        FMul(&c, r2, Q.x, Q.x);
        FMul(&c, x3, r2, Q.x);
        FSub(&c, x3, x3, Q.x); FSub(&c, x3, x3, Q.x); FSub(&c, x3, x3, Q.x);
        FAdd(&c, x3, x3, bm);
        if (BnCmp(l, x3, n) != 0) goto done;
    }

    ETRACE(5);
    /* generator */
    BnFromBytes(tmp, n, cv->gx, cv->size);
    MontMul(&c.mp, G.x, tmp, c.mp.rr);
    BnFromBytes(tmp, n, cv->gy, cv->size);
    MontMul(&c.mp, G.y, tmp, c.mp.rr);
    memcpy(G.z, c.one, (size_t)n * sizeof(Limb));

    ETRACE(6);
    /* scalars: 0 < r,s < n */
    BnFromBytes(rr, n, rp, rl);
    BnFromBytes(ss, n, sp, sl);
    if (BnIsZero(rr, n) || BnCmp(rr, mn.m, n) >= 0) goto done;
    if (BnIsZero(ss, n) || BnCmp(ss, mn.m, n) >= 0) goto done;
    hl = hashLen > cv->size ? cv->size : hashLen;       /* leftmost bits */
    BnFromBytes(e, n, hash, hl);
    if (BnCmp(e, mn.m, n) >= 0) BnSub(e, e, mn.m, n);

    /* w = s^-1 mod n (kept in Montgomery form), u1 = e*w, u2 = r*w */
    MontMul(&mn, sm, ss, mn.rr);
    memcpy(expb, cv->n, cv->size);
    expb[cv->size - 1] = (uint8_t)(expb[cv->size - 1] - 2);
    MontExp(&mn, winv, sm, expb, cv->size);
    MontMul(&mn, u1, e, winv);
    MontMul(&mn, u2, rr, winv);

    ETRACE(7);
    /* R = u1*G + u2*Q */
    Add(&c, &T, &G, &Q);
    memset(R.z, 0, (size_t)n * sizeof(Limb));
    bits = BnBits(u1, n);
    if (BnBits(u2, n) > bits) bits = BnBits(u2, n);
    for (i = bits; i-- > 0; ) {
        int b1 = Bit(u1, i), b2 = Bit(u2, i);
        Dbl(&c, &R, &R);
        if (b1 && b2) Add(&c, &R, &R, &T);
        else if (b1) Add(&c, &R, &R, &G);
        else if (b2) Add(&c, &R, &R, &Q);
    }
    if (IsInf(&c, &R)) goto done;

    ETRACE(8);
    /* x = X / Z^2, compared with r mod n */
    {
        Limb *zi = c.t[0], *z2 = c.t[1], *xa = c.t[2];
        memcpy(expb, cv->p, cv->size);
        expb[cv->size - 1] = (uint8_t)(expb[cv->size - 1] - 2);
        MontExp(&c.mp, zi, R.z, expb, cv->size);        /* Z^-1 */
        FMul(&c, z2, zi, zi);
        FMul(&c, xa, R.x, z2);
        memset(tmp, 0, (size_t)n * sizeof(Limb));
        tmp[0] = 1;
        MontMul(&c.mp, xa, xa, tmp);                    /* leave Montgomery form */
        if (BnCmp(xa, mn.m, n) >= 0) BnSub(xa, xa, mn.m, n);
        ok = (BnCmp(xa, rr, n) == 0);
    }
done:
    ETRACE(100 + ok);
    if (c.w) TlsFree(c.w);
    if (expb) TlsFree(expb);
    if (nSetup) MontFree(&mn);
    if (pSetup) MontFree(&c.mp);
    return ok;
}
