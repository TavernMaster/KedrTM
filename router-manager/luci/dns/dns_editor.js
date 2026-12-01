'use strict';
'require baseclass';

const ports={udp:53,tcp:53,tls:853,https:443};
const portNumber=value => value?.server_port ?? ports[value?.type] ?? 53;

return baseclass.extend({
    portNumber,
    make: function(value, hint, typeLabel) {
        const kinds={udp:'UDP',tcp:'TCP',tls:'DNS over TLS',https:'DNS over HTTPS'};
        const type=E('select',{'data-dns':'type'},[E('option',{value:''},_('По умолчанию')),
            ...Object.keys(kinds).map(key=>E('option',{value:key},kinds[key]))]);
        const server=E('input',{type:'text',maxlength:253,'data-dns':'server',placeholder:'1.1.1.1'}),
            port=E('input',{type:'number',min:1,max:65535,'data-dns':'port'}),
            path=E('input',{type:'text',maxlength:2048,'data-dns':'path'}),
            sni=E('input',{type:'text',maxlength:253,'data-dns':'server_name',placeholder:_('Имя сертификата, если требуется')});
        function field(label,input){return E('label',{class:'kedrtm-field'},[E('span',{},label),input]);}
        const pathBox=field(_('Путь DoH'),path),sniBox=field(_('TLS server name'),sni),
            details=E('div',{class:'kedrtm-form-grid'},[field(_('DNS-сервер'),server),field(_('Порт DNS'),port),pathBox,sniBox]);
        function update(){details.style.display=type.value?'':'none';pathBox.style.display=type.value==='https'?'':'none';
            sniBox.style.display=['tls','https'].includes(type.value)?'':'none';}
        function set(value) {
            type.value=value?.type||'';
            server.value=value?.server||'';
            port.value=portNumber(value);
            path.value=value?.path||'/dns-query';
            sni.value=value?.tls?.server_name||'';
            update();
        }
        type.addEventListener('change',()=>{port.value=ports[type.value]||53;update();});
        const node=E('div',{class:'kedrtm-dns-editor'},[field(typeLabel||_('DNS для соединений'),type),details,
            E('small',{},hint||_('По умолчанию используется DNS сети. Собственный DNS работает через этот метод.'))]);
        set(value);
        return {node,set,read:function(){
            if(!type.value)return null;
            const result={type:type.value,server:server.value.trim(),server_port:Number(port.value)};
            if(type.value==='https')result.path=path.value.trim();
            if(['tls','https'].includes(type.value)&&sni.value.trim())result.tls={server_name:sni.value.trim()};
            return result;
        }};
    }
});
