// Implementasi Shamir's Secret Sharing di GF(2^8) (polinomial AES 0x11b).
// Kode ini ditulis sendiri untuk proyek kuliah; untuk produksi gunakan pustaka teraudit (mis. shamir-secret-sharing).
const exp=new Uint8Array(512),log=new Uint8Array(256);let x=1;
for(let i=0;i<255;i++){exp[i]=x;log[x]=i;let y=x<<1;if(y&256)y^=0x11b;x=y^x;x&=255}
for(let i=255;i<512;i++)exp[i]=exp[i-255];
const mul=(a,b)=>a&&b?exp[log[a]+log[b]]:0,inv=a=>exp[255-log[a]];
export async function split(secret,n,k){
  const out=Array.from({length:n},(_,i)=>{const a=new Uint8Array(secret.length+1);a[secret.length]=i+1;return a});
  for(let j=0;j<secret.length;j++){
    const c=[secret[j],...crypto.getRandomValues(new Uint8Array(k-1))];
    for(let i=0;i<n;i++){let v=0;const xx=i+1;for(let d=k-1;d>=0;d--)v=mul(v,xx)^c[d];out[i][j]=v}
  }
  return out;
}
export async function combine(shares){
  const len=shares[0].length-1,res=new Uint8Array(len);
  for(let j=0;j<len;j++){let s=0;
    for(let a=0;a<shares.length;a++){const xa=shares[a][len];let num=1,den=1;
      for(let b=0;b<shares.length;b++){if(a===b)continue;const xb=shares[b][len];num=mul(num,xb);den=mul(den,xa^xb)}
      s^=mul(shares[a][j],mul(num,inv(den)))}
    res[j]=s}
  return res;
}
