import {useId,useState} from 'react';
import {kindLabels,type LodGraph,type GraphNode,type GraphEdge} from './lodGraph';

const PAGE=8;
const palette:Record<GraphNode['kind'],string>={report:'#8bcfff',check:'#78b6ee',library:'#8bcfff',advisory:'#bca6ed',cve:'#ffad9f',cwe:'#bca6ed',risk:'#f0ca8a',defense:'#a1e2ce',ai:'#d0b3f5',source:'#a8b8ca'};
const shorten=(s:string,max:number)=>s.length>max?s.slice(0,max-1)+'…':s;
export default function LodGraphView({graph,history=false}:{graph:LodGraph;history?:boolean}){
  const [open,setOpen]=useState(false);
  return <section className="panel lod-panel"><h2>LOD RELATIONSHIP GRAPH</h2>
    <p className="muted">{history?'履歴要約に保存された参照のみを表示します。個別のCVEと対策など、失われた関係は推測しません。':'記録済みの観測・候補・公開データ・対策提案を表示します。線は確認された悪用経路や防御効果を表しません。'}</p>
    <button type="button" className="secondary" aria-expanded={open} onClick={()=>setOpen(v=>!v)}>{open?'グラフを閉じる':'関係グラフを開く'}</button>
    {open&&<Explorer graph={graph}/>}
  </section>;
}
function Explorer({graph}:{graph:LodGraph}){
  const [selected,setSelected]=useState('');
  const [page,setPage]=useState(0);
  const marker=useId();
  const index=new Map(graph.nodes.map(n=>[n.id,n]));
  const focus=index.get(selected)??graph.nodes[0];
  if(!focus)return <p>表示できる関係がありません。</p>;
  function choose(id:string){setSelected(id);setPage(0);}
  const adjacent=graph.edges.filter(e=>e.from===focus.id||e.to===focus.id);
  const pageCount=Math.max(1,Math.ceil(adjacent.length/PAGE)),current=Math.min(page,pageCount-1);
  const edges=adjacent.slice(current*PAGE,(current+1)*PAGE);
  const neighbor=(e:GraphEdge)=>index.get(e.from===focus.id?e.to:e.from)!;
  const height=Math.max(145,edges.length*62+24);
  const middle=height/2;
  return <div className="lod-explorer">
    <p>{graph.nodes.length} ノード / {graph.edges.length} 関係{graph.truncated?'（表示上限・元データの打切りあり）':''}</p>
    {graph.truncated&&<p className="muted">全関係を表示していません。元の監査レポートを確認してください。</p>}
    <label htmlFor={marker+'-node'}>中心ノードを選択</label>
    <select id={marker+'-node'} value={focus.id} onChange={e=>choose(e.target.value)}>
      {graph.nodes.map((n,i)=><option key={n.id} value={n.id}>{i+1}. [{kindLabels[n.kind]}] {n.label}</option>)}
    </select>
    <div className="lod-svg-wrap">
      <svg viewBox={'0 0 720 '+height} role="img" aria-label={focus.label+' と関連するノード。詳細と移動操作は下の一覧にあります。'} className="lod-svg">
        <defs><marker id={marker+'-arrow'} markerWidth="8" markerHeight="8" refX="7" refY="4" orient="auto-start-reverse"><path d="M0 0 L8 4 L0 8 Z" fill="#8296ac"/></marker></defs>
        {edges.map((e,i)=>{
          const y=43+i*62, outgoing=e.from===focus.id;
          return <path key={i} d={'M228 '+middle+' C330 '+middle+' 320 '+y+' 460 '+y} stroke="#8296ac" strokeWidth="1.4" fill="none" markerEnd={outgoing?'url(#'+marker+'-arrow)':undefined} markerStart={outgoing?undefined:'url(#'+marker+'-arrow)'}/>;
        })}
        <g><rect x="10" y={middle-28} width="218" height="56" rx="8" fill="#172335" stroke={palette[focus.kind]} strokeWidth="2"/>
          <text x="119" y={middle-7} fill={palette[focus.kind]} fontSize="11" textAnchor="middle">{kindLabels[focus.kind]}</text>
          <text x="119" y={middle+13} fill="#edf5ff" fontSize="13" textAnchor="middle">{shorten(focus.label,17)}</text>
        </g>
        {edges.map((e,i)=>{
          const n=neighbor(e),y=43+i*62;
          return <g key={i}><title>{(e.from===focus.id?'→ ':'← ')+e.label+'：'+n.label}</title>
            <text x="451" y={y-12} fontSize="10" textAnchor="end" fill="#adbed2">{shorten(e.label,20)}</text>
            <rect x="460" y={y-23} width="250" height="46" rx="7" fill="#172335" stroke={palette[n.kind]}/>
            <text x="585" y={y-5} fontSize="10" textAnchor="middle" fill={palette[n.kind]}>{kindLabels[n.kind]}</text>
            <text x="585" y={y+12} fontSize="12" textAnchor="middle" fill="#edf5ff">{shorten(n.label,23)}</text>
          </g>;
        })}
      </svg>
    </div>
    <div className="lod-focus"><h3>{focus.label}</h3><p className="muted">{kindLabels[focus.kind]}{focus.detail?' / '+focus.detail:''}</p>
      {focus.url&&<a href={focus.url} target="_blank" rel="noopener noreferrer">公式参照ページ ↗</a>}
    </div>
    <p>関連する関係 {adjacent.length}件。ノード名を選んでたどれます。</p>
    <div className="actions lod-page"><button type="button" className="secondary" disabled={current===0} onClick={()=>setPage(current-1)}>前へ</button><span>{current+1} / {pageCount}</span><button type="button" className="secondary" disabled={current+1>=pageCount} onClick={()=>setPage(current+1)}>次へ</button><button type="button" className="secondary" onClick={()=>choose(graph.nodes[0].id)}>起点へ</button></div>
    {edges.length===0&&<p className="muted">記録された関連ノードなし。</p>}
    <ul className="lod-edge-list">{edges.map((e,i)=>{
      const n=neighbor(e);
      return <li key={i}><span className="muted">{e.from===focus.id?'→':'←'} {e.label}</span><button type="button" className="secondary" onClick={()=>choose(n.id)}><span style={{color:palette[n.kind]}}>{kindLabels[n.kind]}</span> · {n.label}</button></li>;
    })}</ul>
    <p className="muted">表示はブラウザ内で生成します。外部データは自動取得しません。公式リンクは利用者が選んだ場合だけ開きます。</p>
  </div>;
}
