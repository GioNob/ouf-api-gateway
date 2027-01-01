package it.comune.trieste.ouf.gateway;

import static it.comune.trieste.ouf.gateway.IncidentPositions.*;
import com.fasterxml.jackson.databind.*;
import it.comune.trieste.ouf.authorization.OwnerAuthorization;
import it.comune.trieste.ouf.authorization.ResourceContext;
import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.security.MessageDigest;
import java.sql.*;
import java.time.*;
import java.util.*;
import org.springframework.core.env.Environment;
import org.springframework.http.*;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.server.ResponseStatusException;

@RestController
public class GatewayIncidents {
  private static final List<String> SEVERITY=List.of("CRITICAL","ERROR","WARNING","INFO");
  private static final Set<String> VISIBLE=Set.of("TENANT_OPERATIONAL","PUBLIC_OPERATIONAL");
  private final Path database,positions;
  private final ObjectMapper json;

  public GatewayIncidents(Environment env,ObjectMapper json){
    database=Path.of(env.getRequiredProperty("ouf.summary.database-file")).toAbsolutePath().normalize();
    Path dir=Path.of(env.getProperty("ouf.incidents.position-directory",System.getProperty("java.io.tmpdir")));
    positions=dir.resolve("ouf-positions-"+UUID.nameUUIDFromBytes(database.toString().getBytes(StandardCharsets.UTF_8))+".sqlite");
    this.json=json.copy().enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS);
  }

  @PostMapping("/api/internal/v1/gateway/operations/incidents")
  public Map<String,Object> incidents(@RequestBody JsonNode query,HttpServletRequest request){
    try{
      var owner=OwnerAuthorization.bind(request);
      var p=owner.principal();
      var decision=owner.require("ouf.gateway.operations.incidents",new ResourceContext("capability",null,p.tenantId(),null,Map.of("detailLevel","TENANT_OPERATIONAL")));
      if(!"TENANT_OPERATIONAL".equals(decision.permittedDetailLevel()))throw new SecurityException();
      String identity=json.valueToTree(Arrays.asList(p.tenantId(),p.subjectId(),p.actorType(),p.servicePrincipalId(),p.issuer(),p.audience())).toString();
      return page(query,identity,decision.decisionRef());
    }catch(SecurityException e){throw new ResponseStatusException(HttpStatus.FORBIDDEN,"NOT_AUTHORIZED");}
  }

  Map<String,Object> page(JsonNode q,String principal){return page(q,principal,"local");}

  Map<String,Object> page(JsonNode q,String principal,String policy){
    validate(q);
    boolean resume=q.has("resumeFrom"),continuation=q.has("cursor");
    boolean snapshot=resume||continuation||q.has("snapshot");
    boolean coverage=resume||q.has("coverage");
    int limit=q.path("limit").asInt(50);
    try(var store=snapshot?new IncidentPositions(positions,json):null){
      String identity=hash(principal);
      Position saved=null;
      if(continuation){
        saved=store.load(q.get("cursor").asText(),"page",identity,policy);
        if(saved.coverage()!=coverage)throw conflict();
      }else if(resume){
        saved=store.load(q.get("resumeFrom").asText(),"bookmark",identity,policy);
      }
      if(!Files.isRegularFile(database))throw unavailable();
      Position frame;
      List<Incident> rows;
      try(var db=DriverManager.getConnection("jdbc:sqlite:"+database.toUri()+"?mode=ro&busy_timeout=250")){
        db.setAutoCommit(false);
        long high;
        try(var s=db.createStatement();var r=s.executeQuery("select coalesce(max(sequence_id),0) from gateway_incident_transition")){
          if(!r.next())throw unavailable();
          high=r.getLong(1);
        }
        if(saved!=null){
          if(high<saved.high())throw expired();
          if(!saved.boundary().equals(boundary(db,saved.high())))throw conflict();
        }
        if(continuation)frame=saved;
        else{
          String filters=resume?saved.filters():q.toString();
          if(snapshot&&!resume){
            var f=(com.fasterxml.jackson.databind.node.ObjectNode)q.deepCopy();
            f.remove(List.of("limit","snapshot","coverage"));
            filters=f.toString();
          }
          frame=new Position(identity,policy,UUID.randomUUID().toString(),high,snapshot?boundary(db,high):"",
              resume?saved.high():0,field(q,"resumeFrom"),filters,limit,0,coverage,System.currentTimeMillis()+900000);
        }
        rows=read(db,frame,snapshot);
      }
      return render(rows,frame,store);
    }catch(ResponseStatusException e){throw e;}
    catch(Exception e){throw unavailable();}
  }

  // SQLite commits revisions in order. A retained boundary must still identify the same publication.
  private String boundary(Connection db,long high)throws Exception{
    if(high==0)return "";
    try(var s=db.prepareStatement("select projection from gateway_incident_transition where sequence_id=?")){
      s.setLong(1,high);
      try(var rows=s.executeQuery()){
        if(!rows.next())throw expired();
        return hash(rows.getString(1));
      }
    }
  }

  record Incident(JsonNode data,Instant time,boolean visible){}
  private static final int SNAPSHOT_CAPACITY=20000;
  private static final Comparator<Incident> PRIORITY=Comparator
      .comparing((Incident i)->"RESOLVED".equals(i.data.path("lifecycle_state").asText()))
      .thenComparingInt(i->SEVERITY.indexOf(i.data.path("severity").asText()))
      .thenComparing(i->!i.data.path("action_required").asBoolean())
      .thenComparing(Incident::time,Comparator.reverseOrder())
      .thenComparing(i->i.data.path("incident_id").asText());

  private List<Incident> read(Connection db,Position frame,boolean snapshot)throws Exception{
    JsonNode q=json.readTree(frame.filters());
    if(q.has("sourceId")||q.has("jobId"))return List.of();
    Instant since=q.has("since")?Instant.parse(field(q,"since")):null;
    String sql="""
      with latest as (
        select max(sequence_id) seq from gateway_incident_transition
        where sequence_id<=? and sequence_id>?
          and (? is null or julianday(json_extract(projection,'$.last_seen_at'))<=julianday(?))
        group by incident_id)
      select t.projection,
        (select json_extract(c.projection,'$.visibility_class') from gateway_incident_transition c
         where json_extract(c.projection,'$.dedup_key')=json_extract(t.projection,'$.dedup_key')
         order by c.sequence_id desc limit 1)
      from gateway_incident_transition t join latest on latest.seq=t.sequence_id
      """;
    int capacity=(snapshot?SNAPSHOT_CAPACITY:frame.limit())+1;
    var top=new PriorityQueue<Incident>(PRIORITY.reversed());
    try(var s=db.prepareStatement(sql)){
      s.setLong(1,frame.high());s.setLong(2,frame.low());
      s.setString(3,field(q,"until"));s.setString(4,field(q,"until"));
      try(var rows=s.executeQuery()){
        while(rows.next()){
          JsonNode row=json.readTree(rows.getString(1));
          if(q.has("state")&&!q.get("state").equals(row.get("lifecycle_state")))continue;
          if(q.has("severity")&&!q.get("severity").equals(row.get("severity")))continue;
          Instant time=Instant.parse(row.path("last_seen_at").asText(row.path("first_seen_at").asText()));
          if(since!=null&&time.isBefore(since))continue;
          boolean visible=VISIBLE.contains(row.path("visibility_class").asText())
              &&VISIBLE.contains(Objects.toString(rows.getString(2),""));
          top.add(new Incident(row,time,visible));
          if(top.size()>capacity)top.remove();
        }
      }
    }
    var sorted=new ArrayList<>(top);
    sorted.sort(PRIORITY);
    return sorted;
  }

  private Map<String,Object> render(List<Incident> rows,Position p,IncidentPositions store)throws Exception{
    if(p.offset()>rows.size())throw conflict();
    int end=Math.min(Math.min(rows.size(),SNAPSHOT_CAPACITY),p.offset()+p.limit());
    boolean more=end<rows.size();
    var items=new ArrayList<Map<String,Object>>();
    boolean partial=false;
    for(var incident:rows.subList(p.offset(),end)){
      if(!incident.visible()){partial=true;continue;}
      var row=incident.data();
      var item=new TreeMap<String,Object>();
      for(String key:List.of("incident_id","module","event_type","lifecycle_state","severity","first_seen_at","last_seen_at","resolved_at","error_code","impact_summary","visibility_class","correlation_id","endpoint_ref")){
        JsonNode value=row.get(key);
        if(value!=null&&!value.isNull()){
          if(!value.isTextual()||value.asText().length()>2048)throw unavailable();
          item.put(key,value.asText());
        }
      }
      item.put("action_required",row.path("action_required").asBoolean());
      item.put("occurrence_count",row.path("occurrence_count").asLong());
      items.add(item);
    }
    if(p.coverage()&&rows.stream().anyMatch(i->!i.visible()))partial=true;
    var out=new LinkedHashMap<String,Object>();
    out.put("items",items);
    out.put("partial",partial);
    out.put("truncated",more);
    out.put("authorization",partial?"REDACTED":"AUTHORIZED");
    if(store!=null){
      if(p.expires()<=System.currentTimeMillis())throw expired();
      out.put("until",Instant.ofEpochMilli(p.expires()-900000).toString());
      String expiry=Instant.ofEpochMilli(p.expires()).toString();
      out.put("cursor",store.save(p,"page",p.snapshot()+":"+p.offset()));
      out.put("snapshotRef",p.snapshot());
      out.put("expiresAt",expiry);
      out.put("snapshotExpiresAt",expiry);
      out.put("priorityProfile","ouf.incident-priority.v1");
      out.put("cursorProfile","ouf.incident-owner-cursor.v1");
      out.put("consultationRecorded",false);
      out.put("itemsDigest",hash(json.writeValueAsString(items)));
      if(more&&end<SNAPSHOT_CAPACITY){
        Position next=new Position(p.identity(),p.policy(),p.snapshot(),p.high(),p.boundary(),p.low(),p.parent(),p.filters(),p.limit(),end,p.coverage(),p.expires());
        out.put("nextCursor",store.save(next,"page",p.snapshot()+":"+end));
      }
      if(p.coverage()){
        out.put("bookmarkProfile","ouf.owner-publication-bookmark.v1");
        var coverage=new LinkedHashMap<String,Object>();
        out.put("coverage",coverage);
        boolean complete=store.recordPage(p,!partial);
        if(!more&&!partial){
          if(!complete)throw conflict();
          boolean unchanged=p.parent()!=null&&p.low()==p.high();
          coverage.put("noPublicationProgress",unchanged);
          if(p.parent()!=null)coverage.put("parentBookmark",p.parent());
          String key=json.writeValueAsString(List.of(p.identity(),p.policy(),p.filters(),p.high(),p.boundary()));
          var bookmark=new Position(p.identity(),p.policy(),null,p.high(),p.boundary(),0,null,p.filters(),0,0,true,
              System.currentTimeMillis()+Duration.ofDays(90).toMillis());
          out.put("publicationBookmark",unchanged?p.parent():store.save(bookmark,"bookmark",key));
        }
      }
    }
    if(json.writeValueAsBytes(out).length>512*1024)throw unavailable();
    return out;
  }

  private static void validate(JsonNode q){
    if(!q.isObject())throw bad();
    boolean cursor=q.has("cursor"),resume=q.has("resumeFrom"),coverage=q.has("coverage");
    Set<String> allowed=cursor?Set.of("cursor","coverage"):resume?Set.of("resumeFrom","limit"):
        coverage?Set.of("snapshot","coverage","state","limit"):q.has("snapshot")?Set.of("snapshot","state","limit","since"):
        Set.of("limit","state","severity","sourceId","jobId","since","until");
    q.fieldNames().forEachRemaining(k->{if(!allowed.contains(k))throw bad();});
    if(coverage&&(!q.get("coverage").isBoolean()||!q.get("coverage").asBoolean()||!cursor&&!q.has("snapshot")))throw bad();
    if(q.has("snapshot")&&(!q.get("snapshot").isBoolean()||!q.get("snapshot").asBoolean()))throw bad();
    if(q.has("limit")){
      var n=q.get("limit");
      if(!n.isIntegralNumber()||!n.canConvertToInt()||n.asInt()<1||n.asInt()>100)throw bad();
    }
    for(String name:List.of("cursor","resumeFrom","jobId")){
      if(!q.has(name))continue;
      String token=field(q,name);
      try{
        UUID uuid=UUID.fromString(token);
        if(!uuid.toString().equals(token)||uuid.equals(new UUID(0,0)))throw bad();
      }catch(IllegalArgumentException e){throw bad();}
    }
    if(q.has("state")&&!Set.of("OPEN","RECOVERING","RESOLVED").contains(field(q,"state")))throw bad();
    if(q.has("severity")&&!SEVERITY.contains(field(q,"severity")))throw bad();
    String source=field(q,"sourceId");
    if(source!=null&&(source.isBlank()||source.length()>200))throw bad();
    try{
      Instant now=Instant.now(),until=q.has("until")?Instant.parse(field(q,"until")):now;
      if(until.isAfter(now.plusSeconds(1)))throw bad();
      if(q.has("since")){
        Instant since=Instant.parse(field(q,"since"));
        if(since.isAfter(until))throw bad();
      }
    }catch(DateTimeException e){throw bad();}
  }

  static String hash(String value)throws Exception{
    return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
  }
  private static String field(JsonNode q,String key){var v=q.get(key);if(v==null)return null;if(!v.isTextual())throw bad();return v.asText();}
  private static ResponseStatusException bad(){return new ResponseStatusException(HttpStatus.BAD_REQUEST,"INVALID_INCIDENT_QUERY");}
  static ResponseStatusException unavailable(){
    return new ResponseStatusException(HttpStatus.SERVICE_UNAVAILABLE,"OPERATIONAL_STORE_UNAVAILABLE"){
      @Override public HttpHeaders getHeaders(){
        var headers=new HttpHeaders();
        headers.set(HttpHeaders.RETRY_AFTER,"5");
        return headers;
      }
    };
  }
}
