/* Mesin steganografi bersama (halaman Watermark dan Steganografi).
   Membaca pengaturan dari elemen: key, ipos, ix, iy, meth. */
(function(){
var $=function(i){return document.getElementById(i)};
var DC=40,RP=3,CF=[[2,3],[3,2]],BS=[];
for(var u=0;u<8;u++){BS[u]=[];for(var x=0;x<8;x++)BS[u][x]=(u?.5:Math.sqrt(1/8))*Math.cos((2*x+1)*u*Math.PI/16)}
var CT=['rot13','caesar','atbash','vigenere','transposisi'],LB={rot13:'ROT13',caesar:'Caesar',atbash:'Atbash',vigenere:'Vigenère',transposisi:'Transposisi'};

/* ---- berkas ---- */
function decode(f){
  return new Promise(function(ok,no){
    var u=URL.createObjectURL(f),im=new Image();
    im.onload=function(){
      var c=document.createElement('canvas');c.width=im.naturalWidth;c.height=im.naturalHeight;
      var x=c.getContext('2d',{willReadFrequently:true});x.fillStyle='#fff';x.fillRect(0,0,c.width,c.height);x.drawImage(im,0,0);
      URL.revokeObjectURL(u);
      var live=false;try{live=x.getImageData(c.width-1,c.height-1,1,1).data[3]===255}catch(e){}
      if(!live){no(new Error('Foto ('+im.naturalWidth+' × '+im.naturalHeight+' px) terlalu besar untuk memori browser di perangkat ini. Bacalah di laptop.'));return}
      ok(c);
    };
    im.onerror=function(){URL.revokeObjectURL(u);no(new Error('Foto tidak bisa dibaca: '+f.name))};
    im.src=u;
  });
}
function blob(c,type,q){return new Promise(function(r){c.toBlob(r,type,q||.92)})}

/* ---- utilitas ---- */
function crc(b){var t=crc.t,c;if(!t){t=crc.t=[];for(var n=0;n<256;n++){c=n;for(var k=0;k<8;k++)c=c&1?0xEDB88320^(c>>>1):c>>>1;t[n]=c>>>0}}var r=-1;for(var i=0;i<b.length;i++)r=t[(r^b[i])&255]^(r>>>8);return(r^-1)>>>0}
function hash(s){var h=2166136261;for(var i=0;i<s.length;i++){h^=s.charCodeAt(i);h=Math.imul(h,16777619)}return h>>>0}
function gcd(a,b){while(b){var t=a%b;a=b;b=t}return a}
function plan(N,key,s0){
  var d=1;
  if(key){d=hash(key+'#')%(N-1)+1;while(gcd(d,N)!==1)d=d%(N-1)+1}
  return{s:s0,d:d};
}
function slot(P,N,i){var p=(P.s+i*P.d)%N;return(p/3|0)*4+p%3}
function fx(){return[$('ix').value/100,$('iy').value/100]}
function startL(W,H){var f=fx();return(Math.round(f[1]*(H-1))*W+Math.round(f[0]*(W-1)))*3}
function startD(bw,bh){var f=fx();return Math.round(f[1]*(bh-1))*bw+Math.round(f[0]*(bw-1))}
function xy(s,W){var p=s/3|0;return'('+(p%W)+', '+(p/W|0)+')'}
function bxy(b,bw){return'('+(b%bw*8)+', '+((b/bw|0)*8)+')'}
function lumaY(D,W,H){var Y=new Float32Array(W*H);for(var i=0,j=0;i<Y.length;i++,j+=4)Y[i]=.299*D[j]+.587*D[j+1]+.114*D[j+2];return Y}
function coef(Y,W,bx,by,k){
  var u=CF[k][0],v=CF[k][1],s=0;
  for(var i=0;i<8;i++){var row=(by*8+i)*W+bx*8,bi=BS[u][i];for(var j=0;j<8;j++)s+=Y[row+j]*bi*BS[v][j]}
  return s;
}

/* muatan: [penanda sandi 0,67,id] [bagian logo 0,76,w,h,bit...] teks */
function payload(text,cid,lg){
  var t=new TextEncoder().encode(text),pre=cid>=0?[0,67,cid]:[],l=lg||[],o=new Uint8Array(pre.length+l.length+t.length);
  o.set(pre);o.set(l,pre.length);o.set(t,pre.length+l.length);return o;
}
function logoBytes(logo,tr,n){
  var c=document.createElement('canvas');c.width=c.height=n;var x=c.getContext('2d',{willReadFrequently:true}),
      k=Math.min(n/logo.width,n/logo.height),w=logo.width*k,h=logo.height*k;
  x.drawImage(logo,(n-w)/2,(n-h)/2,w,h);
  var D=x.getImageData(0,0,n,n).data,o=new Uint8Array(4+Math.ceil(n*n/8));o[1]=76;o[2]=n;o[3]=n;
  for(var i=0;i<n*n;i++){var a=D[i*4+3],l=.299*D[i*4]+.587*D[i*4+1]+.114*D[i*4+2];if(a>=128&&(tr||l<128))o[4+(i>>3)]|=1<<(7-(i&7))}
  return o;
}
function unpack(b){
  var i=0,o={};
  if(b.length>=3&&b[0]===0&&b[1]===67&&b[2]<CT.length){o.cipher=CT[b[2]];i=3}
  if(b.length>=i+4&&b[i]===0&&b[i+1]===76){
    var n=b[i+2],m=b[i+3],k=i+4+Math.ceil(n*m/8);
    if(n&&m&&b.length>=k){o.logo={w:n,h:m,bits:b.slice(i+4,k)};i=k}
  }
  o.t=new TextDecoder().decode(b.slice(i));return o;
}
function pack(txt){
  var d=new Uint8Array(10+txt.length),v=new DataView(d.buffer);
  d[0]=75;d[1]=83;v.setUint32(2,txt.length);v.setUint32(6,crc(txt));d.set(txt,10);return d;
}

/* ---- sisipkan ---- */
function embed(src,dst,txt){
  var W=src.width,H=src.height,img=src.getContext('2d').getImageData(0,0,W,H),D=img.data,orig=new Uint8ClampedArray(D),
      key=$('key').value,dct=$('meth').value==='dct',
      bw=W>>3,bh=H>>3,nb=bw*bh,N=W*H*3,cap=dct?((nb/RP|0)>>3)-10:(N>>3)-10;
  if(!txt.length)return{ok:false,msg:'Isi pesan terlebih dahulu'};
  if(cap<txt.length)return{ok:false,msg:'Muatan '+txt.length+' byte terlalu besar. Maksimum '+Math.max(cap,0)+' byte untuk foto ini; pakai logo lebih kecil atau pesan lebih pendek.'};
  var data=pack(txt),bits=data.length*8,at,i,b;
  if(dct){
    var s0=startD(bw,bh),P=plan(nb,key,s0),Y=lumaY(D,W,H);at=bxy(s0,bw);
    for(i=0;i<bits;i++){
      b=(data[i>>3]>>(7-(i&7)))&1;var off=b?DC/2:0;
      for(var r=0;r<RP;r++){
        var blk=(P.s+(i*RP+r)*P.d)%nb,bx=blk%bw,by=blk/bw|0,d=[0,0];
        for(var k=0;k<2;k++){var c=coef(Y,W,bx,by,k);d[k]=Math.round((c-off)/DC)*DC+off-c}
        for(var y=0;y<8;y++)for(var x=0;x<8;x++){
          var dv=d[0]*BS[2][y]*BS[3][x]+d[1]*BS[3][y]*BS[2][x],q=((by*8+y)*W+bx*8+x)*4;
          D[q]+=dv;D[q+1]+=dv;D[q+2]+=dv;
        }
      }
    }
  }else{
    var s1=startL(W,H),P1=plan(N,key,s1);at=xy(s1,W);
    for(i=0;i<bits;i++){var j=slot(P1,N,i);D[j]=(D[j]&254)|((data[i>>3]>>(7-(i&7)))&1)}
  }
  dst.width=W;dst.height=H;dst.getContext('2d').putImageData(img,0,0);
  var se=0;for(var p=0;p<D.length;p+=4)for(var z=0;z<3;z++){var e=D[p+z]-orig[p+z];se+=e*e}
  var ps=se?(10*Math.log10(65025*W*H*3/se)).toFixed(1)+' dB':'tak terhingga';
  return{ok:true,msg:'Muatan '+txt.length+' byte ('+(dct?'DCT':'LSB')+') mulai di piksel '+at+' · ukuran keluaran '+W+' × '+H+' px · kapasitas '+cap+' byte · PSNR '+ps+(dct?'. Aman dikirim sebagai JPG atau PNG.':'. Simpan sebagai PNG saja.')};
}

/* ---- baca ---- */
function parse(by,cap){
  if(by(0)!==75||by(1)!==83)return null;
  var len=((by(2)<<24)|(by(3)<<16)|(by(4)<<8)|by(5))>>>0,sum=((by(6)<<24)|(by(7)<<16)|(by(8)<<8)|by(9))>>>0;
  if(len>cap)return null;
  var m=new Uint8Array(len);for(var i=0;i<len;i++)m[i]=by(10+i);
  return crc(m)===sum?m:null;
}
function mkL(D,N){return function(s,d){var P={s:s,d:d};return function(i){var v=0;for(var b=0;b<8;b++)v=(v<<1)|(D[slot(P,N,i*8+b)]&1);return v}}}
function mkD(soft,nb){return function(s,d){return function(i){var v=0;for(var b=0;b<8;b++){var t=0;for(var r=0;r<RP;r++)t+=soft[(s+((i*8+b)*RP+r)*d)%nb];v=(v<<1)|(t>0?1:0)}return v}}}
function softD(D,W,H,bw,bh){
  var Y=lumaY(D,W,H),soft=new Float32Array(bw*bh);
  for(var by=0;by<bh;by++)for(var bx=0;bx<bw;bx++){
    var s=0;
    for(var k=0;k<2;k++){var c=coef(Y,W,bx,by,k),d0=Math.abs(c-Math.round(c/DC)*DC),e=c-DC/2,d1=Math.abs(e-Math.round(e/DC)*DC);s+=d0-d1}
    soft[by*bw+bx]=s;
  }
  return soft;
}
function search(N,key,s0,mk,cap,step){
  var d=plan(N,key,0).d,m,s;
  if($('ipos').value!=='auto'){m=parse(mk(s0,d),cap);return m?[s0,m]:null}
  for(s=0;s<N;s+=step){m=parse(mk(s,d),cap);if(m)return[s,m]}
  return null;
}
function readImg(src){
  var W=src.width,H=src.height,key=$('key').value,D=src.getContext('2d').getImageData(0,0,W,H).data,r,
      bw=W>>3,bh=H>>3,nb=bw*bh,N=W*H*3,dec=function(b){return new TextDecoder().decode(b)};
  if(nb>=300){
    r=search(nb,key,startD(bw,bh),mkD(softD(D,W,H,bw,bh),nb),((nb/RP|0)>>3)-10,1);
    if(r)return Object.assign({m:'DCT',at:bxy(r[0],bw)},unpack(r[1]));
  }
  if(N>=100){
    r=search(N,key,startL(W,H),mkL(D,N),(N>>3)-10,3);
    if(r)return Object.assign({m:'LSB',at:xy(r[0],W)},unpack(r[1]));
  }
  return null;
}
function jpgTest(c){return blob(c,'image/jpeg',.7).then(decode).then(function(d){return!!readImg(d)})}

/* ---- ZIP (tanpa kompresi, cukup untuk PNG/JPG) ---- */
function zip(files){
  var parts=[],cd=[],off=0,cdl=0,enc=new TextEncoder();
  files.forEach(function(f){
    var n=enc.encode(f.name),c=crc(f.data),L=f.data.length,h=new DataView(new ArrayBuffer(30)),e=new DataView(new ArrayBuffer(46));
    h.setUint32(0,0x04034b50,true);h.setUint16(4,20,true);h.setUint16(6,0x0800,true);h.setUint16(12,0x21,true);
    h.setUint32(14,c,true);h.setUint32(18,L,true);h.setUint32(22,L,true);h.setUint16(26,n.length,true);
    parts.push(h.buffer,n,f.data);
    e.setUint32(0,0x02014b50,true);e.setUint16(4,20,true);e.setUint16(6,20,true);e.setUint16(8,0x0800,true);e.setUint16(14,0x21,true);
    e.setUint32(16,c,true);e.setUint32(20,L,true);e.setUint32(24,L,true);e.setUint16(28,n.length,true);e.setUint32(42,off,true);
    cd.push(e.buffer,n);off+=30+n.length+L;cdl+=46+n.length;
  });
  var z=new DataView(new ArrayBuffer(22));
  z.setUint32(0,0x06054b50,true);z.setUint16(8,files.length,true);z.setUint16(10,files.length,true);z.setUint32(12,cdl,true);z.setUint32(16,off,true);
  return new Blob(parts.concat(cd,[z.buffer]),{type:'application/zip'});
}
function save(b,fn){
  var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=fn;
  document.body.appendChild(a);a.click();a.remove();setTimeout(function(){URL.revokeObjectURL(a.href)},3000);
}

/* ---- UI bersama: posisi/kunci dan daftar foto ---- */
function posHTML(){
  return '<label class="fld" data-m="SR">Kunci acak piksel (opsional)<input class="in w" id="key" placeholder="Kosong = urutan biasa" spellcheck="false"></label>'+
   '<label class="fld" data-m="SR">Posisi awal pesan<select class="in w" id="ipos"><option value="tl">Kiri atas</option><option value="c">Tengah</option><option value="br">Kanan bawah</option><option value="custom">Kustom (geser X dan Y)</option><option value="auto" disabled hidden>Otomatis (cari)</option></select></label>'+
   '<label class="fld" data-m="SR">Posisi X <b id="ix_v"></b><input type="range" id="ix" min="0" max="100" value="0"></label>'+
   '<label class="fld" data-m="SR">Posisi Y <b id="iy_v"></b><input type="range" id="iy" min="0" max="100" value="0"></label>';
}
function bindPos(){
  var PR={tl:[0,0],c:[50,50],br:[100,100]};
  ['ix','iy'].forEach(function(i){
    function u(){$(i+'_v').textContent=$(i).value+'%'}u();
    $(i).addEventListener('input',function(e){u();if(e.isTrusted)$('ipos').value='custom'});
  });
  $('ipos').onchange=function(){var p=PR[this.value];if(p){$('ix').value=p[0];$('iy').value=p[1];$('ix').dispatchEvent(new Event('input'));$('iy').dispatchEvent(new Event('input'))}};
}
function setAuto(on){
  var au=$('ipos').querySelector('[value=auto]');au.hidden=au.disabled=!on;
  if(!on&&$('ipos').value==='auto')$('ipos').value='custom';
}
function photos(o){
  var P={items:[],cur:-1,base:document.createElement('canvas')},tok=0,b=P.base,bx=b.getContext('2d',{willReadFrequently:true}),
      file=document.createElement('input'),dz=$(o.drop);
  file.type='file';file.accept='image/*';file.multiple=true;b.hidden=true;$(o.vIn).appendChild(b);
  P.add=function(fs){
    var n=P.items.length;
    [].forEach.call(fs,function(f){if(/^image\//.test(f.type))P.items.push({file:f,name:f.name.replace(/\.[^.]+$/,'')})});
    if(P.items.length===n){o.say('Berkas harus berupa gambar.');return}
    P.sel(n);
  };
  P.sel=function(i){
    P.cur=i;var my=++tok;P.render();
    decode(P.items[i].file).then(function(c){
      if(my!==tok)return;
      b.width=c.width;b.height=c.height;bx.drawImage(c,0,0);
      $(o.ph).hidden=true;b.hidden=false;
      $(o.info).textContent=P.items[i].file.name+' · '+c.width+' × '+c.height+' px · '+P.items.length+' foto';
      o.onSel();
    }).catch(function(e){o.say(e.message)});
  };
  P.render=function(){
    var l=$(o.list);l.innerHTML='';
    P.items.forEach(function(it,i){
      var s=document.createElement('span'),a=document.createElement('button'),x=document.createElement('button');
      s.className='seg';a.textContent=it.file.name;a.setAttribute('aria-pressed',String(i===P.cur));a.onclick=function(){P.sel(i)};
      x.textContent='×';x.title='Hapus';x.setAttribute('aria-label','Hapus '+it.file.name);x.onclick=function(){P.del(i)};
      s.appendChild(a);s.appendChild(x);l.appendChild(s);
    });
    o.onList();
  };
  P.del=function(i){
    if(i>=0)P.items.splice(i,1);
    if(!P.items.length){P.cur=-1;tok++;b.hidden=true;$(o.ph).hidden=false;$(o.info).textContent='Belum ada foto';o.onEmpty();P.render();return}
    P.sel(Math.min(i,P.items.length-1));
  };
  $(o.pick).onclick=function(){file.click()};
  $(o.clr).onclick=function(){P.items.length=0;P.del(-1)};
  file.onchange=function(){P.add(file.files);file.value=''};
  dz.addEventListener('dragover',function(e){e.preventDefault();dz.classList.add('drag')});
  dz.addEventListener('dragleave',function(){dz.classList.remove('drag')});
  dz.addEventListener('drop',function(e){e.preventDefault();dz.classList.remove('drag');P.add(e.dataTransfer.files)});
  return P;
}

window.S={CT:CT,LB:LB,decode:decode,blob:blob,crc:crc,payload:payload,logoBytes:logoBytes,unpack:unpack,embed:embed,readImg:readImg,jpgTest:jpgTest,zip:zip,save:save,posHTML:posHTML,bindPos:bindPos,setAuto:setAuto,photos:photos};
})();
