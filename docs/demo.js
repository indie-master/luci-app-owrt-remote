'use strict';

const surface = document.getElementById('surface');
const scenario = document.getElementById('scenario');
const tabs = document.getElementById('tabs');
const content = document.getElementById('content');
const sections = [
    ['Обзор парка', 'Карточка роутера', 'Карта подключений', 'Мастер установки', 'Fleet Updater', 'Global Logs', 'Настройки'],
    ['Состояние', 'Настройки подключения', 'Служба', 'Обновление']
];
let active = 0, serving = true, checked = false, step = 0, updated = false, selected = true, installed = false, lastUpdateOK = false;
const devices = [
    { name: 'Лабораторный роутер', id: 'lab-router', model: 'OpenWrt · ARM64', ram: '112 / 256 МиБ', cpu: '8%', version: '10' },
    { name: 'Гостевой роутер', id: 'guest-router', model: 'OpenWrt · MIPS LE', ram: '73 / 128 МиБ', cpu: '4%', version: '11' },
    { name: 'Новый роутер', id: 'new-router', model: 'Ожидает агента', ram: '—', cpu: '—', version: '—' }
];
function el(tag, cls, value) {
    const n = document.createElement(tag);
    if (cls) n.className = cls;
    if (value !== undefined) n.textContent = value;
    return n;
}
function append(parent, ...children) { parent.append(...children); return parent; }
function card(title, message, tone = '') {
    return append(el('article','demo-card'), el('h3','demo-muted',title), el('p',tone,message));
}
function button(label, fn, cls = '') {
    const b = el('button', 'demo-btn ' + cls, label);
    b.type = 'button';
    b.onclick = () => { fn(); render(); content.focus(); };
    return b;
}
function section(title, ...children) {
    return append(el('section','demo-panel'),el('h2','',title),...children);
}
function grid(...items) { return append(el('div','demo-grid'),...items); }
function kv(entries) {
    const dl=el('dl','demo-kv');
    for (const [k,v] of entries) append(dl,el('dt','demo-muted',k),el('dd','',v));
    return dl;
}
function render() {
    const hub = surface.selectedIndex === 0;
    const failed = scenario.selectedIndex === 1;
    const disconnected = scenario.selectedIndex === 2 || !serving;
    const bad = failed || disconnected;
    const nav = sections[surface.selectedIndex];
    const ssh = disconnected ? 'Не проверено' : failed ? 'Недоступен' : 'Доступен';
    const luci = disconnected ? 'Не проверено' : 'Доступен';
    const tone = disconnected ? 'demo-muted' : failed ? 'bad' : 'ok';
    const version = installed ? '11' : '10';
    tabs.replaceChildren(...nav.map((label,i)=>{
        const b=el('button','demo-nav'+(active===i?' active':''),label); b.type='button';
        b.setAttribute('aria-current',active===i?'page':'false');
        b.onclick=()=>{active=i;render();tabs.children[i].focus();}; return b;
    }));
    content.replaceChildren(el('p','demo-muted', (hub?'HUB':'Роутер')+' / '+nav[active]),el('h1','demo-heading',nav[active]));
    function add(...nodes){content.append(...nodes);}
    function statusGrid(){
        return grid(
            card('Служба агента',serving?'Работает':'Остановлена',serving?'ok':'bad'),
            card('Xray',serving?'Запущен':'Не запущен',serving?'ok':'bad'),
            card('Последний heartbeat',disconnected?'Нет связи':'10:15:03 UTC',disconnected?'bad':'ok'),
            card('Обратный LuCI',luci,disconnected?'demo-muted':'ok'),
            card('Обратный SSH',ssh,tone)
        );
    }
    function routerCard(d,i){
        const pending=i===2, lost=i===0&&disconnected;
        const box=el('article','demo-card demo-router');
        append(box,el('h3','',d.name),el('p','demo-muted',d.model),
            el('p',pending?'demo-warn':lost?'bad':'ok',pending?'Ожидает подключения':lost?'Офлайн':'Онлайн'),
            kv([['Технический ID',d.id],['CPU',d.cpu],['RAM',d.ram],['Сборка',i===0?version:d.version]]));
        if(!pending)append(box,el('p','demo-muted',i===0?'LuCI: '+luci+' · SSH: '+ssh:'LuCI и SSH доступны'));
        if(i===0)append(box,button('Подробнее',()=>active=1));
        return box;
    }
    if(hub && active===0){
        add(append(el('div','demo-kpis'),...[
            ['Всего','3'],['Онлайн',disconnected?'1':'2'],['Офлайн',disconnected?'1':'0'],['Ожидают','1'],
            ['CPU HUB','12%'],['RAM HUB','37%'],['Диск HUB','42%']
        ].map(x=>card(...x))));
        add(section('Устройства',grid(...devices.map(routerCard))));
    }else if(hub && active===1){
        add(section('Лабораторный роутер',statusGrid(),kv([['ID','lab-router'],['Транспорт','WSS/TLS'],['Агент','сборка '+version],['Профиль','Подтверждён']])),button('Открыть панель агента',()=>{surface.selectedIndex=1;active=0;}));
    }else if(hub && active===2){
        const map=append(el('div','demo-map'),card('Docker HUB','HTTPS · WSS/TLS'),el('div','demo-arrow','↓  Исходящие подключения  ↑'),grid(card('Лабораторный роутер','LuCI: '+luci+' · SSH: '+ssh,tone),card('Гостевой роутер','LuCI и SSH доступны','ok')));
        add(section('Маршруты подключения',map));
    }else if(hub && active===3){
        const steps=['Сценарий установки','Подготовка карточки','Команда и приглашение','Проверка результата'];
        const strip=el('div','demo-steps');
        steps.forEach((v,i)=>append(strip,el('span',i===step?'current':'',String(i+1)+'. '+v)));
        const texts=['Установка нового устройства с WSS/TLS.','Карточка lab-new · профиль WSS/TLS. В демонстрации Xray не изменяется.','В рабочем HUB здесь выдаётся проверенная команда и одноразовый код. Демо не генерирует действующих приглашений.',bad?'Проверка не завершена: симуляция ошибки обратного канала.':'Heartbeat, LuCI и SSH подтверждены (симуляция).'];
        const actions=el('div','demo-actions');
        if(step>0)append(actions,button('Назад',()=>step--));
        append(actions,button(step===3?'Начать заново':'Далее',()=>step=(step+1)%4,'primary'));
        add(section(steps[step],strip,el('p','',texts[step]),actions));
    }else if(hub && active===4){
        const label=el('label','demo-check');
        const cb=el('input');cb.type='checkbox';cb.checked=selected;cb.onchange=()=>{selected=cb.checked;render();};append(label,cb,el('span','','Лабораторный роутер · сборка '+version));
        const start=button(updated?'Повторить сценарий':'Имитировать обновление',()=>{updated=true;lastUpdateOK=!bad;if(lastUpdateOK)installed=true;},'primary');start.disabled=!selected;
        add(section('Подписанный каталог 11',label,el('p','demo-muted','Обновление выполняется только в памяти браузера.'),start,updated?card('Результат',lastUpdateOK?'Обновление подтверждено.':'Проверка не пройдена. Выполнен откат.',lastUpdateOK?'ok':'bad'):el('p','demo-muted','Ожидает запуска')));
    }else if(hub && active===5){
        add(section('Журнал событий',card('10:15:03 UTC · INFO','Heartbeat принят','ok'),card('10:15:08 UTC · '+(bad?'WARN':'INFO'),bad?'Не получено подтверждение обратного канала':'Оба обратных канала подтверждены',bad?'bad':'ok'),card('10:15:15 UTC · INFO','Проверка подписанного каталога')));
    }else if(hub && active===6){
        add(section('Серверный профиль',kv([['Адрес','https://hub.example'],['Транспорт','WSS/TLS'],['Защита Xray','HOLD включён'],['Режим','Только демонстрация']])));
    }else if(!hub && active===0){
        add(section('Состояние',statusGrid(),grid(card('Автозапуск','Включён','ok'),card('HUB URL','https://hub.example'))),section('Версии и сведения об установке',kv([['Продукт',installed?'0.1.0-preview.6':'0.1.0-preview.5'],['Агент',installed?'0.1.3':'0.1.2'],['Подписанная сборка',version],['Upstream','v126-r10']])),section('Маршрут подключения',grid(card('Этот роутер','lab-router'),card('Xray → VPS','WSS/TLS · 443'),card('Heartbeat → HUB','Интервал 30 секунд'))));
    }else if(!hub && active===1){
        add(section('Настройки роутера',kv([['Router ID','lab-router'],['Название','Лабораторный роутер'],['HUB','https://hub.example'],['Транспорт','WSS/TLS'],['Heartbeat','30 секунд']]),el('p','demo-muted','Параметры демонстрационные. Реальные ключи и пароли не используются.')));
    }else if(!hub && active===2){
        add(section('Управление службой',card('Агент',serving?'Работает':'Остановлен',serving?'ok':'bad'),append(el('div','demo-actions'),button('Запустить',()=>serving=true,'primary'),button('Перезапустить',()=>serving=true),button('Остановить',()=>serving=false,'danger'))));
    }else{
        add(section('Проверка каталога',card('Подписанная сборка',version),card('Каталог',!checked?'Ещё не проверен':bad?'Ошибка проверки':installed?'Установлена последняя версия':'Доступна сборка 11',!checked?'demo-muted':bad?'bad':'ok'),button('Имитировать проверку',()=>checked=true,'primary')));
    }
}
surface.onchange=()=>{active=0;render();};
scenario.onchange=()=>{updated=false;checked=false;installed=false;lastUpdateOK=false;serving=true;render();};
render();
