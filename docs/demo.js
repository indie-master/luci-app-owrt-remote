'use strict';

const surface = document.getElementById('surface');
const scenario = document.getElementById('scenario');
const tabs = document.getElementById('tabs');
const content = document.getElementById('content');
const sections = [
    ['Дашборд', 'Карта подключений', 'Мастер установки', 'Fleet Updater', 'Global Logs', 'Настройки'],
    ['Состояние', 'Настройки подключения', 'Служба', 'Обновление']
];
let active = 0;
let serving = true;
let checked = false;
let step = 0;
let update = false;

function card(title, message, tone = '') {
    const node = document.createElement('article');
    node.className = 'card';
    const heading = document.createElement('h3');
    const text = document.createElement('p');
    heading.textContent = title;
    text.textContent = message;
    text.className = tone;
    node.append(heading, text);
    return node;
}

function render() {
    const hub = surface.selectedIndex === 0;
    const failed = scenario.selectedIndex !== 0;
    const disconnected = scenario.selectedIndex === 2;
    const section = sections[surface.selectedIndex][active];
    tabs.replaceChildren(...sections[surface.selectedIndex].map((label, index) => {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = label;
        button.setAttribute('aria-pressed', String(index === active));
        button.onclick = () => { active = index; render(); tabs.children[index].focus(); };
        return button;
    }));
    const heading = document.createElement('h2');
    heading.textContent = section;
    const grid = document.createElement('div');
    grid.className = 'grid';
    content.replaceChildren(heading, grid);
    const add = (...items) => grid.append(card(...items));
    function action(label, callback) {
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = label;
        button.onclick = () => { callback(); render(); content.querySelector('button')?.focus(); };
        content.append(button);
    }
    const ssh = disconnected ? 'Неизвестно' : failed ? 'Ошибка проверки' : 'Доступен';
    if (section === 'Дашборд') {
        add('Роутеры', disconnected ? '1 онлайн · 1 офлайн · 1 ожидает подключения' : '2 онлайн · 1 ожидает подключения');
        add('HUB', 'CPU 12% · RAM 37% · Диск 42%');
        add('Лабораторный роутер', 'WSS/TLS · Xray работает · LuCI доступен · SSH: ' + ssh, failed ? 'bad' : 'ok');
        add('Гостевой роутер', 'WSS/TLS · LuCI и SSH доступны', 'ok');
        add('Новая карточка', 'Ожидает подключения');
    } else if (section === 'Карта подключений') {
        add('HUB → лабораторный роутер', 'LuCI: доступен · SSH: ' + ssh);
        add('HUB → гостевой роутер', 'LuCI: доступен · SSH: доступен');
    } else if (section === 'Мастер установки') {
        const steps = ['Выберите сценарий', 'Подготовьте карточку', 'Запустите локальный установщик', 'Проверьте LuCI и SSH'];
        add('Шаг ' + (step + 1), steps[step]);
        action(step === 3 ? 'Сначала' : 'Далее', () => step = (step + 1) % steps.length);
    } else if (section === 'Fleet Updater') {
        add('Лабораторный роутер', update ? failed ? 'Проверка канала не пройдена. Выполнен откат.' : 'Обновление проверено.' : 'Доступен подписанный комплект 11', failed ? 'bad' : '');
        action(update ? 'Сбросить демонстрацию' : 'Имитировать обновление', () => update = !update);
    } else if (section === 'Global Logs') {
        add('10:15:03 · INFO', 'Устройство подключено');
        add('10:15:08 · ' + (failed ? 'WARN' : 'INFO'), failed ? 'SSH: проверка не пройдена' : 'Обратные каналы подтверждены');
    } else if (section === 'Настройки' || section === 'Настройки подключения') {
        add('Адрес HUB', 'https://hub.example');
        add('Транспорт', 'WSS/TLS');
        add(hub ? 'Серверный Xray' : 'Порт', hub ? 'HOLD' : 'TCP 443');
    } else if (section === 'Служба') {
        add('Служба агента', serving ? 'Работает' : 'Остановлена', serving ? 'ok' : 'bad');
        action(serving ? 'Имитировать остановку' : 'Имитировать запуск', () => serving = !serving);
    } else if (section === 'Обновление') {
        add('Каталог', checked ? failed ? 'Ошибка проверки каталога' : 'Установлена последняя версия' : 'Каталог ещё не проверен');
        action('Имитировать проверку', () => checked = true);
    } else {
        add('Служба агента', serving ? 'Работает' : 'Остановлена', serving ? 'ok' : 'bad');
        add('Xray', serving ? 'Работает' : 'Остановлен');
        add('Heartbeat', disconnected ? 'Данные устарели' : '10:15:03 UTC');
        add('LuCI', disconnected ? 'Неизвестно' : 'Доступен');
        add('SSH', ssh, failed ? 'bad' : 'ok');
        add('Версии', 'Агент 0.1.3 · сборка 11');
    }
}
surface.onchange = () => { active = 0; render(); };
scenario.onchange = render;
render();
