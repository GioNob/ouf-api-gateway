package it.comune.trieste.ouf.gateway;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.file.Path;
import java.sql.*;
import java.util.UUID;
import org.springframework.http.HttpStatus;
import org.springframework.web.server.ResponseStatusException;

/** Private read positions only. The collector database remains read-only. */
final class IncidentPositions implements AutoCloseable {
  record Position(String identity,String policy,String snapshot,long high,String boundary,
                  long low,String parent,String filters,int limit,int offset,boolean coverage,long expires) {}

  private final Connection db;
  private final ObjectMapper json;

  IncidentPositions(Path file,ObjectMapper json) throws SQLException {
    this.json=json;
    db=DriverManager.getConnection("jdbc:sqlite:"+file.toUri()+"?busy_timeout=250");
    try(var s=db.createStatement()){
      s.execute("pragma max_page_count=6144");
      s.execute("""
        create table if not exists positions(
          token text primary key, kind text not null, lookup text unique not null,
          expires integer not null, body text not null, checksum text not null, snapshot text, complete integer default 0)
        """);
      s.execute("create index if not exists expiry on positions(expires)");
    }catch(SQLException e){db.close();throw e;}
  }

  Position load(String token,String kind,String identity,String policy) throws Exception {
    try(var s=db.prepareStatement("select body,checksum,expires from positions where token=? and kind=?")){
      s.setString(1,token);
      s.setString(2,kind);
      try(var rows=s.executeQuery()){
        if(!rows.next())throw missing();
        String body=rows.getString(1);
        if(!GatewayIncidents.hash(body).equals(rows.getString(2)))throw conflict();
        Position p=json.readValue(body,Position.class);
        if(!identity.equals(p.identity()))throw missing();
        if(!policy.equals(p.policy()))throw conflict();
        if(Math.min(p.expires(),rows.getLong(3))<=System.currentTimeMillis())throw expired();
        return p;
      }
    }
  }

  String save(Position p,String kind,String key) throws Exception {
    String lookup=GatewayIncidents.hash(kind+key);
    String body=json.writeValueAsString(p);
    String token=UUID.randomUUID().toString();
    db.setAutoCommit(false);
    try {
      try(var cleanup=db.prepareStatement("delete from positions where expires<=?")){
        cleanup.setLong(1,System.currentTimeMillis());
        cleanup.executeUpdate();
      }
      try(var s=db.prepareStatement("""
          insert into positions select ?,?,?,?,?,?,?,0 where (select count(*) from positions)<16000
          on conflict(lookup) do nothing
          """)){
        s.setString(1,token);
        s.setString(2,kind);
        s.setString(3,lookup);
        s.setLong(4,p.expires());
        s.setString(5,body);
        s.setString(6,GatewayIncidents.hash(body));
        s.setString(7,p.snapshot());
        s.executeUpdate();
      }
      try(var s=db.prepareStatement("select token from positions where lookup=?")){
        s.setString(1,lookup);
        try(var rows=s.executeQuery()){
          if(!rows.next())throw GatewayIncidents.unavailable();
          token=rows.getString(1);
        }
      }
      db.commit();
      return token;
    }catch(Exception e){db.rollback();throw e;}
    finally{db.setAutoCommit(true);}
  }

  boolean recordPage(Position p,boolean complete)throws Exception{
    try(var s=db.prepareStatement("update positions set complete=? where lookup=?")){
      s.setInt(1,complete?1:0);
      s.setString(2,GatewayIncidents.hash("page"+p.snapshot()+":"+p.offset()));
      if(s.executeUpdate()!=1)throw expired();
    }
    try(var s=db.prepareStatement("select count(*) from positions where snapshot=? and complete=1")){
      s.setString(1,p.snapshot());
      try(var rows=s.executeQuery()){
        return rows.next()&&rows.getInt(1)==1+p.offset()/p.limit();
      }
    }
  }
  static ResponseStatusException missing(){return new ResponseStatusException(HttpStatus.NOT_FOUND,"POSITION_NOT_FOUND");}
  static ResponseStatusException conflict(){return new ResponseStatusException(HttpStatus.CONFLICT,"POSITION_CHANGED");}
  static ResponseStatusException expired(){return new ResponseStatusException(HttpStatus.GONE,"POSITION_EXPIRED");}
  public void close() throws SQLException {db.close();}
}
